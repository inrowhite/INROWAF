-- 离线检查 JSON 原文、解码变体、节点预算和表单计数。仅用合成标签记录匹配顺序。
local old_path, old_ngx = package.path, ngx
package.path = "waf/?.lua;" .. package.path
local json = require "lib.json"
local body = assert(loadfile("waf/lib/body.lua"))()
local text, calls, marker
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
    return false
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

local raw = '{"k":"%2541"}'
check(raw, "marker", nil, "A", "application/example+json")
eq(table.concat(calls, "|"), raw .. '|{"k":"%41"}|{"k":"A"}|k|%2541|%41|A', "正文及变体先于键和值")
check(raw, "marker", nil, raw)
eq(#calls, 1, "原文命中后停止")
check([[{"\u006b":"tail"}]], "marker", nil, "k")
eq(#calls, 2, "转义键命中后停止")
check('{"k":"a","k":"b"}', nil, { json_max_fields = 3 })
eq(table.concat(calls, "|"), '{"k":"a","k":"b"}|k|b', "保留重复键的解码行为")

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
