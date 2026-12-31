-- lib/json.lua
-- 极简 JSON 编解码，纯 Lua 5.1 兼容实现。
--
-- 为什么不 require "cjson"：Tengine 默认不打包 lua-cjson，
-- 管理页面不该额外引入一个必须单独编译安装的 .so 依赖。
--
-- 只覆盖管理页面需要的子集：对象、数组、字符串（含 \u 转义与代理对）、
-- 数字、true/false/null。数组与空表的区分用显式的 setmetatable 标记。

local _M = {}

_M.null = setmetatable({}, { __tostring = function() return "null" end })

local ARRAY_MT = { __jsontype = "array" }

--- 把 table 显式标记为 JSON 数组（即使是空表）
function _M.array(t)
    return setmetatable(t or {}, ARRAY_MT)
end


------------------------------------------------------------------------
-- 编码
------------------------------------------------------------------------

local ESCAPES = {
    ['"'] = '\\"',
    ["\\"] = "\\\\",
    ["\b"] = "\\b",
    ["\f"] = "\\f",
    ["\n"] = "\\n",
    ["\r"] = "\\r",
    ["\t"] = "\\t",
}

local function escape_string(s)
    return (s:gsub('[%z\1-\31\\"]', function(c)
        local e = ESCAPES[c]
        if e then
            return e
        end
        return string.format("\\u%04x", c:byte())
    end))
end


local function is_array(t)
    if getmetatable(t) == ARRAY_MT then
        return true
    end
    local n = 0
    for k in pairs(t) do
        if type(k) ~= "number" then
            return false
        end
        n = n + 1
    end
    -- 空表按对象处理，需要数组语义时用 json.array{}
    return n > 0 and n == #t
end


local encode_value

local function encode_table(t, out)
    if is_array(t) then
        out[#out + 1] = "["
        for i = 1, #t do
            if i > 1 then
                out[#out + 1] = ","
            end
            encode_value(t[i], out)
        end
        out[#out + 1] = "]"
        return
    end

    out[#out + 1] = "{"
    local first = true
    local keys = {}
    for k in pairs(t) do
        keys[#keys + 1] = k
    end
    table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)

    for i = 1, #keys do
        local k = keys[i]
        local v = t[k]
        if v ~= nil then
            if not first then
                out[#out + 1] = ","
            end
            first = false
            out[#out + 1] = '"' .. escape_string(tostring(k)) .. '":'
            encode_value(v, out)
        end
    end
    out[#out + 1] = "}"
end


encode_value = function(v, out)
    local tv = type(v)
    if v == nil or v == _M.null then
        out[#out + 1] = "null"
    elseif tv == "boolean" then
        out[#out + 1] = v and "true" or "false"
    elseif tv == "number" then
        if v ~= v or v == math.huge or v == -math.huge then
            out[#out + 1] = "null"
        elseif math.floor(v) == v and math.abs(v) < 1e15 then
            out[#out + 1] = string.format("%.0f", v)
        else
            out[#out + 1] = string.format("%.14g", v)
        end
    elseif tv == "string" then
        out[#out + 1] = '"' .. escape_string(v) .. '"'
    elseif tv == "table" then
        encode_table(v, out)
    else
        out[#out + 1] = "null"
    end
end


function _M.encode(v)
    local out = {}
    encode_value(v, out)
    return table.concat(out)
end


------------------------------------------------------------------------
-- 解码
------------------------------------------------------------------------

local function utf8_char(cp)
    if cp < 0x80 then
        return string.char(cp)
    elseif cp < 0x800 then
        return string.char(0xC0 + math.floor(cp / 0x40), 0x80 + cp % 0x40)
    elseif cp < 0x10000 then
        return string.char(0xE0 + math.floor(cp / 0x1000),
                           0x80 + math.floor(cp / 0x40) % 0x40,
                           0x80 + cp % 0x40)
    end
    return string.char(0xF0 + math.floor(cp / 0x40000),
                       0x80 + math.floor(cp / 0x1000) % 0x40,
                       0x80 + math.floor(cp / 0x40) % 0x40,
                       0x80 + cp % 0x40)
end


local decode_value

local function skip_ws(s, i)
    -- 紧凑 JSON 的分隔符之间通常没有空白，直接检查当前字节。
    local b = s:byte(i)
    if b ~= 32 and b ~= 9 and b ~= 13 and b ~= 10 then return i end
    local _, e = s:find("^[ \t\r\n]*", i)
    return e + 1
end


local DECODE_ESCAPES = {
    b = "\b", f = "\f", n = "\n", r = "\r", t = "\t",
    ['"'] = '"', ["\\"] = "\\", ["/"] = "/",
}


-- 仅借用可选的 C 解码器处理单个带简单转义的长字符串。
-- 对象、重复键、数字、深度及错误位置仍由原解析器决定。Tengine 无此依赖时照常工作。
local has_native, native = pcall(require, "cjson.safe")
local native_decode = has_native and type(native) == "table" and native.decode

local function simple_string(s, i, quote)
    while s:byte(quote - 1) == 92 do
        local first = quote - 1
        while s:byte(first - 1) == 92 do first = first - 1 end
        if (quote - first) % 2 == 0 then break end
        quote = s:find('"', quote + 1, true)
        if not quote then return end
    end
    if quote - i < 256 then return end
    local token = s:sub(i - 1, quote)
    if token:find("\\u", 1, true) or token:find("\0", 1, true) then return end
    local ok, value = pcall(native_decode, token)
    if ok and type(value) == "string" then return value, quote + 1 end
end

local function decode_string(s, i)
    -- 只在首个引号前查找反斜杠，避免每个短字段都搜索剩余的整篇 JSON。
    local quote = s:find('"', i, true)
    if quote then
        local value = s:sub(i, quote - 1)
        if not value:find("\\", 1, true) then
            return value, quote + 1
        end
        if native_decode and #s - i >= 256 then
            local decoded, pos = simple_string(s, i, quote)
            if decoded then return decoded, pos end
        end
    end

    -- 有转义时逐段追加原文，保留转义解析顺序和错误位置。
    local buf = {}
    while true do
        local first = i
        local b = s:byte(i)
        while b and b ~= 34 and b ~= 92 do  -- 双引号或反斜杠
            i = i + 1
            b = s:byte(i)
        end
        if not b then
            return nil, i, "unterminated string"
        end
        if first < i then
            buf[#buf + 1] = s:sub(first, i - 1)
        end
        if b == 34 then
            return table.concat(buf), i + 1
        end

        local n = s:sub(i + 1, i + 1)
        if n == "u" then
            local hex = s:sub(i + 2, i + 5)
            local cp = tonumber(hex, 16)
            if not cp then
                return nil, i, "bad \\u escape"
            end
            i = i + 6
            -- 代理对
            if cp >= 0xD800 and cp <= 0xDBFF and s:sub(i, i + 1) == "\\u" then
                local lo = tonumber(s:sub(i + 2, i + 5), 16)
                if lo and lo >= 0xDC00 and lo <= 0xDFFF then
                    cp = 0x10000 + (cp - 0xD800) * 0x400 + (lo - 0xDC00)
                    i = i + 6
                end
            end
            buf[#buf + 1] = utf8_char(cp)
        else
            if not DECODE_ESCAPES[n] then
                return nil, i, "bad escape \\" .. n
            end
            buf[#buf + 1] = DECODE_ESCAPES[n]
            i = i + 2
        end
    end
end


decode_value = function(s, i)
    i = skip_ws(s, i)
    local c = s:sub(i, i)

    if c == "{" then
        local obj = {}
        i = skip_ws(s, i + 1)
        if s:sub(i, i) == "}" then
            return obj, i + 1
        end
        while true do
            i = skip_ws(s, i)
            if s:sub(i, i) ~= '"' then
                return nil, i, "expected object key"
            end
            local key
            key, i = decode_string(s, i + 1)
            if not key then
                return nil, i, "bad object key"
            end
            i = skip_ws(s, i)
            if s:sub(i, i) ~= ":" then
                return nil, i, "expected ':'"
            end
            local val
            val, i = decode_value(s, i + 1)
            if i == nil then
                return nil, i, "bad value"
            end
            obj[key] = val
            i = skip_ws(s, i)
            local sep = s:sub(i, i)
            if sep == "}" then
                return obj, i + 1
            elseif sep ~= "," then
                return nil, i, "expected ',' or '}'"
            end
            i = i + 1
        end
    end

    if c == "[" then
        local arr = {}
        i = skip_ws(s, i + 1)
        if s:sub(i, i) == "]" then
            return _M.array(arr), i + 1
        end
        while true do
            local val
            val, i = decode_value(s, i)
            if i == nil then
                return nil, i, "bad array value"
            end
            arr[#arr + 1] = val
            i = skip_ws(s, i)
            local sep = s:sub(i, i)
            if sep == "]" then
                return _M.array(arr), i + 1
            elseif sep ~= "," then
                return nil, i, "expected ',' or ']'"
            end
            i = i + 1
        end
    end

    if c == '"' then
        return decode_string(s, i + 1)
    end

    if c == "t" and s:sub(i, i + 3) == "true" then
        return true, i + 4
    end
    if c == "f" and s:sub(i, i + 4) == "false" then
        return false, i + 5
    end
    if c == "n" and s:sub(i, i + 3) == "null" then
        return _M.null, i + 4
    end

    local num = s:match("^-?%d+%.?%d*[eE]?[-+]?%d*", i)
    if num and num ~= "" and num ~= "-" then
        local n = tonumber(num)
        if n then
            return n, i + #num
        end
    end

    return nil, i, "unexpected character '" .. c .. "' at " .. i
end


function _M.decode(text)
    if type(text) ~= "string" or text == "" then
        return nil, "empty input"
    end

    local value, i, err = decode_value(text, 1)
    if value == nil then
        return nil, err or "invalid json"
    end

    i = skip_ws(text, i)
    if i <= #text then
        return nil, "trailing data at " .. i
    end

    if value == _M.null then
        return nil
    end

    return value
end


return _M
