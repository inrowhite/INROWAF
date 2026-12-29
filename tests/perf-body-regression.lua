-- 离线检查 JSON 原文、解码变体、节点预算和表单计数。仅用合成标签记录匹配顺序。
local old_path, old_ngx = package.path, ngx
package.path = "waf/?.lua;" .. package.path
local json = require "lib.json"
local body = assert(loadfile("waf/lib/body.lua"))()
local text, calls, marker, excluded
local checks = 0

local function eq(actual, expected, label)
    checks = checks + 1
    assert(actual == expected, label .. " expected " .. tostring(expected) .. ", got " .. tostring(actual))
end

local long = string.rep("parcel 2026 ", 10000)
for _, value in ipairs({ "", "中文", long, "\0", "\b\f\n\r\t", 'a"b\\c', long .. '界"\\' .. long }) do
    eq(json.decode(json.encode(value)), value, "字符串往返")
end
eq(json.decode([["a\/b\u4E2D\uD83D\uDE42c"]]), "a/b中🙂c", "斜杠及 Unicode 转义")
local truncated = [[{"key":[true,"\u96e]]
local parsed, invalid, reason = pcall(json.decode, truncated)
eq(parsed, true, "截断 Unicode 转义返回解析错误而不抛异常")
eq(invalid, nil, "无效字符串不能作为有效 JSON")
eq(type(reason), "string", "保留解析失败信息")
local encoded = json.encode(long .. 'a"b')
local _, err = json.decode(encoded .. "x")
eq(err, "trailing data at " .. (#encoded + 1), "转义后的错误位置")
for _, case in ipairs({
    { [["tail\z"]], [[bad escape \z]] },
    { [["tail\uzzzz"]], [[bad \u escape]] },
    { [["tail\"]], "unterminated string" },
    { [[{"a\z":0}]], "bad object key" },
}) do
    local value, message = json.decode(case[1])
    eq(value, nil, "无效 JSON")
    eq(message, case[2], "原有解码错误")
end

ngx = {
    var = {},
    req = { read_body = function() end, get_body_data = function() return text end },
    unescape_uri = function(s)
        return (s:gsub("%%(%x%x)", function(hex) return string.char(tonumber(hex, 16)) end))
    end,
}

local function match(_, s)
    calls[#calls + 1] = s
    if s == marker then return true, "marker" end
    return false, nil, nil, excluded
end

local function check(input, expected, options, stop, media)
    text, calls, marker = input, {}, stop
    body.init(options or {}, {}, {}, match)
    ngx.var.http_content_type = media or "application/json"
    ngx.var.http_content_length = tostring(#text)
    local hit, rule, kind = body.check()
    eq(hit, expected ~= nil, "命中")
    eq(rule, expected, "原因")
    eq(kind, expected and "post-body" or nil, "类别")
end

-- 无正文请求照常读正文并检查临时文件，无需取媒体类型。有正文时无需查临时文件。
local types, files, reads = 0, 0, 0
local vars = ngx.var
ngx.var = setmetatable({}, { __index = function(_, name)
    if name == "http_content_type" then
        types = types + 1
        return "Application/Json; charset=UTF-8"
    end
end })
ngx.req.read_body = function() reads = reads + 1 end
ngx.req.get_body_file = function() files = files + 1 end
body.init({}, {}, {}, match)
eq(body.check(), false, "无正文")
eq(reads, 1, "没有长度也读取正文")
eq(files, 1, "检查正文是否落盘")
eq(types, 0, "无正文不读取类型")
ngx.var.http_transfer_encoding = "chunked"
eq(body.check(), true, "分块正文不可用仍拒绝")
eq(types, 0, "不可用正文不读取类型")
text, calls, marker = '{"k":"value"}', {}, "value"
eq(body.check(), true, "分块正文按混合大小写媒体类型解析")
eq(files, 2, "内存正文不查临时文件")
eq(types, 1, "内存正文读取一次类型")
ngx.var = vars
ngx.req.get_body_file = nil

local raw = '{"k":"%2541"}'
check(raw, "marker", nil, "A", "application/example+json")
eq(table.concat(calls, "|"), raw .. '|{"k":"%41"}|{"k":"A"}|k|%2541|%41|A', "正文及变体先于键和值")
check(raw, "marker", nil, raw)
eq(#calls, 1, "原文命中后停止")
check(truncated, "marker", nil, truncated)
check(truncated, nil)
eq(#calls, 1, "无效 JSON 仍完整检查原文")
check([[{"\u006b":"tail"}]], "marker", nil, "k")
eq(#calls, 2, "转义键命中后停止")
check('{"k":"a","k":"b"}', nil, { json_max_fields = 3 })
eq(table.concat(calls, "|"), '{"k":"a","k":"b"}|k|b', "保留重复键的解码行为")

-- 模拟已核对的必要条件排除了原文。解码产生的字节仍要逐个检查；
-- 即使所有字符串都由原文覆盖，也不省略结构和节点限制。
excluded = true
local pad = string.rep("x", 300)
local prefix = '{"pad":"' .. pad .. '",'
check(prefix .. '"k":"value"}', nil)
eq(#calls, 1, "原文覆盖未转义键值")
for _, char in ipairs({'"', "\\", "/", "\b", "\f", "\n", "\r", "\t"}) do
    local value = "x" .. char .. "y"
    local encoded_value = char == "/" and [["x\/y"]] or json.encode(value)
    check(prefix .. '"k":' .. encoded_value .. '}', "marker", nil, value)
    check(prefix .. encoded_value .. ':0}', "marker", nil, value)
end
check(prefix .. [["k":"\u0041"}]], "marker", nil, "A")
check(prefix .. [["\u006b":"value"}]], "marker", nil, "k")
check(prefix .. [["k":"\u002541"}]], "marker", nil, "A")
check(prefix .. [["k":"%2541"}]], "marker", nil, "A")
check(prefix .. '"k":null}', "json field limit exceeded", { json_max_fields = 4 })
check(prefix .. '"k":"a","k":"b"}', nil, { json_max_fields = 5 })
check(prefix .. '"k":[0]}', "json depth limit exceeded", { json_max_depth = 2 })
excluded = nil
check(prefix .. '"k":"value"}', "marker", nil, "value")

for n = 0, 7 do
    local value = long:sub(1, 100) .. string.rep("\\", n) .. '"[{{[[]' .. string.rep("\\", n)
    check(json.encode({ k = value }), "marker", { json_max_depth = 2 }, value)
    check('[' .. json.encode(value) .. ',[[]]]', "json depth limit exceeded", { json_max_depth = 2 })
    eq(#calls, 1, "结构深度预检先于递归检查")
end
check('{"k":"[[[[', nil, { json_max_depth = 1 })
check('[[1]]', "json field limit exceeded", { json_max_fields = 2, json_max_depth = 2 })
check('[[1]]', "json depth limit exceeded", { json_max_fields = 3, json_max_depth = 2 })
check('{"k":null}', "json field limit exceeded", { json_max_fields = 2 })
check(json.encode({ k = long }), "marker", nil, long)

local form = "application/x-www-form-urlencoded"
check("k=" .. long .. "&&", nil, { form_max_fields = 3 }, nil, form)
check("k=" .. long .. "&&&", "form field limit exceeded", { form_max_fields = 3 }, nil, form)
eq(#calls, 0, "表单超限先于规则检查")
check("k=%26&v=2", "marker", { form_max_fields = 2 }, "k=&&v=2", form)
eq(#calls, 2, "仅在表单原文中计数字段")

local decode = json.decode
json.decode = function() error("simulated decoder error") end
check('{"key":"value"}', nil)
eq(#calls, 1, "解码异常仍保留原文检查")
json.decode = decode
package.path, ngx = old_path, old_ngx
print(("OK   %d body and JSON checks passed"):format(checks))
