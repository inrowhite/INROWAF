-- 在隔离 OpenResty 实例中使用真实 PCRE 对比预筛与原始路径的处置、规则和 ID。
local rules = require "lib.rules"
local conf = require "config"
local checks = 0

-- 长正常文本应在两条匹配路径下均放行，且不能因运行错误而放行。
for _, namespace in ipairs({"args", "cookie"}) do
    local obj = rules.compile(rules.load(conf.RulePath, namespace), namespace)
    local filter = obj.filter
    for _, size in ipairs({1, 64, 500, 1500, 50000}) do
        for _, gap in ipairs({string.rep(" ", size), string.rep("\t", size),
                "/*" .. string.rep("a", size), string.rep("/**/", size),
                "/*" .. string.rep("x", size) .. "*/", string.rep("b", size)}) do
            local text = "alert" .. gap .. " report"
            obj.filter = nil
            assert(not rules.match(obj, text))
            obj.filter = filter
            assert(not rules.match(obj, text))
            assert(rules.stats().runtime_errors == 0)
            checks = checks + 1
        end
    end
end
local samples = {
    "../", ":$", "$" .. "{", "select item from", "union select", "having 0", "sleep()",
    "database (", "etc/passwd", "group by x(", "echo(", "java.lang", "<iframe",
    "alert(", "confirm (", "prompt(", "<svg ", "onerror=", "onload=", "onclick=",
    "ontoggle=", "onanimationstart=", "onanimationend=", "ontransitionend=",
    "onmouseover=", "onfocus=", "or 2=2", "and 3=3", "' or x=y", "' and x=y",
    "'--", "' #", "'/*", "; select", "waitfor delay(", "pg_sleep(", "benchmark(",
    "{{key}}", "{%key%}", "<%=key%>", "class.module.classLoader", "jndi:dns",
    "rO0AB", 'O:1:"', "a:1:{", "php://", "%0dlocation", "..\\", "win.ini", "boot.ini",
    ";ls", "|ls", "||ls", "&&ls", "\096ls\096", "%c1%", "%e0%8", "%f0%8", "\192", "\224\128", "\240\128",
    "select item limit", "SeLeCt\n记录\nFrOm", "UNION\n目录\nsEleCt", "%0aHTTP/", "%0d%0alocation",
    "WAITFOR DELAY'", "pg_sleep\"", "benchmark'", "etc///PASSWD", "%c0%", "\193", "\224\159", "\240\143",
}
-- 对比同一份 Lua 解析器在有、无可选字符串加速时的结果和错误位置。
do
    local original = package.loaded["cjson.safe"]
    local fast = assert(loadfile(conf.RulePath .. "../lib/json.lua"))()
    package.loaded["cjson.safe"] = {}
    local slow = assert(loadfile(conf.RulePath .. "../lib/json.lua"))()
    package.loaded["cjson.safe"] = original
    for _, n in ipairs({0, 254, 255, 256, 257, 4096}) do
        for _, tail in ipairs({[[\n]], [[\\]], [[\/]], [[\u4e2d]], [[\z]], "\0", [[\"]], [[\\\"]]}) do
            local token = '"x\\n' .. string.rep("界", n) .. tail .. '"'
            for _, text in ipairs({token, token .. "!", token:sub(1, -2)}) do
                local a, b = fast.decode(text)
                local c, d = slow.decode(text)
                assert(a == c and b == d, "escaped string decoder changed result")
                checks = checks + 1
            end
        end
    end
end
local padding = string.rep("x9_", 175) .. " "

local function compare(obj, subject, except)
    local original = obj.filter
    obj.filter = nil
    local a, b, c = rules.match(obj, subject, except)
    obj.filter = original
    local x, y, z = rules.match(obj, subject, except)
    assert(a == x and b == y and c == z, "different verdict, rule or ID")
    checks = checks + 1
    return x
end

do
    local lines = rules.load(conf.RulePath, "url")
    local urls = rules.compile(lines, "url")
    assert(urls.filter and urls.filter.short)
    for _, part in ipairs({"echo", "books", "id_rsa", "id_dsa", "actuator", "druid", "swagger-ui",
            "v2/api-docs", "v3/api-docs", "server-status", "server-info", "jmx-console", "web-console",
            "invoker/EJB", "invoker/JMX", "debug", "waf-config", "wafapi", "nginx_status",
            "a.bak", ".env", "jndi:", "%c1%", "\192", "中文", "ab\0cd"}) do
        for _, size in ipairs({0, 230, 250, 260}) do
            local text = "/" .. string.rep("x",size) .. "/" .. part:upper() .. "?page=2"
            compare(urls, text)
            compare(urls, text, function() return true end)
        end
    end
    lines[#lines+1] = "^/local_marker$"
    local custom = rules.compile(lines, "url")
    assert(not custom.filter and rules.match(custom, "/local_marker"))
end

for _, name in ipairs({"args", "cookie"}) do
    local lines = rules.load(conf.RulePath, name)
    local all = rules.compile(lines, name)
    assert(all.filter.long and all.joined and #all.rejected == 0, name)
    for i, pattern in ipairs(lines) do
        local one = rules.compile({pattern}, name)
        assert(one.filter.long, name .. " long filter missing for rule " .. i)
        if pattern:find("alert|confirm|prompt", 1, true) then
            assert(one.exec[1] ~= pattern and one.list[1] == pattern)
            for _, a in ipairs({"", " ", "/", "/**/", "/* */", "/*note*/", "/*(*/", "/*", "*/"}) do
                for _, b in ipairs({"", "\t", "/*x*/", "/*a b*/", "/**/", "*/", "/*("}) do
                    for _, tail in ipairs({"(", " report"}) do
                        local text = "Confirm" .. a .. b .. tail
                        local from, _, err = ngx.re.find(text, pattern, "ijso")
                        assert(not err)
                        local hit, label, id = rules.match(one, text)
                        assert(hit == (from ~= nil), "compiled call rule differs")
                        if hit then
                            assert(label == pattern and id == one.ids[1])
                            assert(not rules.match(one, text, function() return true end))
                        end
                        checks = checks + 1
                    end
                end
            end
            for _, n in ipairs({63,64,65}) do
                assert(rules.match(one, "prompt"..string.rep("/*x*/", n).."(") == (n <= 64))
            end
            for _, n in ipairs({499,500,501}) do
                assert(rules.match(one, "alert/*"..string.rep("x", n).."*/(") == (n <= 500))
            end
        end
        local covered = false
        for _, sample in ipairs(samples) do
            if ngx.re.find(sample, pattern, "ijso") then
                covered = true
                for _, s in ipairs({padding .. sample, sample:upper() .. " " .. padding,
                                    padding .. sample .. " " .. padding}) do
                    assert(compare(one, s), name .. " sample lost for rule " .. i)
                    assert(not compare(one, s, function() return true end))
                    assert(compare(all, s))
                    compare(all, s, function(_, id) return id == all.ids[i] end)
                end
            end
        end
        assert(covered, name .. " needs a parity fixture for rule " .. i)
    end
    for _, size in ipairs({255, 256, 257, 512, 4096, 16384}) do
        for _, chunk in ipairs({"ABC123", "中文", "mixed-case", "abc\0", "red green blue ",
                                "select dates and group tickets ", "lang=zh; city=%E6%9D%B1; ", "from=0&limit=20&"}) do
            local text = string.rep(chunk, math.ceil(size / #chunk)):sub(1, size)
            compare(all, text)
            compare(all, text .. " select x from")
        end
    end
    -- 纯多字节正文中也要保留字节规则。ASCII 信号可以在字段末尾首次出现。
    local unicode = string.rep("测试", 128)
    assert(not compare(all, unicode))
    for _, suffix in ipairs({"\192", "\193", "\224\128", "\240\143"}) do
        assert(compare(all, unicode .. suffix) == (name == "args"))
    end
    for _, suffix in ipairs({'O:100:"', "a:200:{", "select id limit"}) do
        assert(compare(all, unicode .. suffix))
    end
    assert(not compare(all, string.rep("2026-12-29T20:00:03.000Z ", 64)))
    local extra = "local_label_[0-9]+"
    lines[#lines + 1] = extra
    local extended = rules.compile(lines, name)
    assert(not extended.filter and compare(extended, padding .. "local_label_123"))
end
-- 短字段的必要条件单独验证。借助短哨兵模式启用短筛，避免重复大模式
-- 超出合并正则的编译上限。测试时另行确认哨兵的必要片段没有掩盖分支。
local short = {}
for _, sample in ipairs(samples) do short[#short + 1] = sample end
for word in ("user current_user database schema connection_id define eval file_get_contents "
        .. "include require require_once shell_exec phpinfo system passthru preg_match "
        .. "execute echo print print_r var_dump fpopen showmodaldialog"):gmatch("%S+") do
    short[#short + 1] = word .. "("
end
for word in ("select insert update delete drop alter create exec execute declare"):gmatch("%S+") do
    short[#short + 1] = ";\t" .. word
end
for _, word in ipairs({"php", "phar", "expect", "zip"}) do
    short[#short + 1] = word .. [[://]]
end
for _, sep in ipairs({"", " ", "\t", "\n", "\v", "\f", "\r", "\t \r\n"}) do
    for word in ("cat ls id whoami uname pwd wget curl nc bash sh chmod rm"):gmatch("%S+") do
        short[#short + 1] = ";" .. sep .. word
    end
    if sep ~= "" then
        for _, word in ipairs({"or", "and"}) do
            short[#short + 1] = word .. sep .. "1=1"
            short[#short + 1] = "'" .. word .. sep .. "x=y"
        end
    end
end

local function check_boundaries(one, all, sample)
    local upper = sample:upper()
    local tail = string.rep("f", 254 - #sample)
    -- 255 字节走短筛，256 字节起切换长筛。UA 只有短筛，长输入必须回到原规则。
    for _, text in ipairs({sample, upper .. " " .. tail, tail .. " " .. upper,
                           tail .. "  " .. upper, "中" .. tail .. " " .. upper}) do
        assert(compare(one, text))
        assert(compare(all, text))
        assert(not compare(one, text, function() return true end))
        compare(all, text, function(_, id) return id == one.ids[1] end)
    end
end

for _, name in ipairs({"args", "cookie"}) do
    local lines = rules.load(conf.RulePath, name)
    local all = rules.compile(lines, name)
    assert(all.filter.short)
    for i, pattern in ipairs(lines) do
        local sentinel, fragment = [[java\.lang]], "a.la"
        if pattern == sentinel then sentinel, fragment = [[\$\{]], "$" end
        local isolated = {pattern}
        for j = 2, 16 do isolated[j] = sentinel end
        local one = rules.compile(isolated, name)
        assert(one.joined and one.filter.short and #one.rejected == 0, name .. " " .. i)
        if pattern:find("alert|confirm|prompt", 1, true) then
            assert(one.exec[1] ~= pattern and one.list[1] == pattern)
            for _, a in ipairs({"", " ", "/", "/**/", "/* */", "/*note*/", "/*(*/", "/*", "*/"}) do
                for _, b in ipairs({"", "\t", "/*x*/", "/*a b*/", "/**/", "*/", "/*("}) do
                    for _, tail in ipairs({"(", " report"}) do
                        local text = "Confirm" .. a .. b .. tail
                        local from, _, err = ngx.re.find(text, pattern, "ijso")
                        assert(not err)
                        local hit, label, id = rules.match(one, text)
                        assert(hit == (from ~= nil), "compiled call rule differs")
                        if hit then
                            assert(label == pattern and id == one.ids[1])
                            assert(not rules.match(one, text, function() return true end))
                        end
                        checks = checks + 1
                    end
                end
            end
            for _, n in ipairs({63,64,65}) do
                assert(rules.match(one, "prompt"..string.rep("/*x*/", n).."(") == (n <= 64))
            end
            for _, n in ipairs({499,500,501}) do
                assert(rules.match(one, "alert/*"..string.rep("x", n).."*/(") == (n <= 500))
            end
        end
        local covered = false
        for _, sample in ipairs(short) do
            if ngx.re.find(sample, pattern, "ijso") then
                assert(not sample:lower():find(fragment, 1, true))
                check_boundaries(one, all, sample)
                covered = true
            end
        end
        assert(covered, name .. " needs a short fixture for rule " .. i)
    end
    lines[#lines + 1] = "custom_[a-z]+"
    local custom = rules.compile(lines, name)
    assert(not custom.filter and compare(custom, "custom_label"))
end

local ua = rules.compile(rules.load(conf.RulePath, "user-agent"), "user-agent")
assert(ua.joined and ua.filter.short and ua.total == 1)
for branch in ua.list[1]:gmatch("[^()|]+") do
    check_boundaries(ua, ua, branch)
    assert(compare(ua, branch:lower()))
end
local custom = rules.compile({ua.list[1], "other_client"}, "user-agent")
assert(not custom.filter and compare(custom, "other_client"))

-- 联合预筛只能在两个规则组都没有候选且不需要解码时返回 false。
local args = rules.compile(rules.load(conf.RulePath, "args"), "args")
local joint = assert(rules.ua_filter(ua, args))
assert(not rules.ua_filter(custom, args))
assert(not rules.ua_filter(ua, rules.compile({"other_client"}, "args")))
assert(not rules.ua_possible(joint, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"))
local function ua_candidate(value)
    assert(rules.ua_possible(joint, value), "joint UA filter lost a candidate")
    checks = checks + 1
end
for word in ua.list[1]:gmatch("[^()|]+") do
    ua_candidate(word:lower())
    ua_candidate(string.rep("z", 254 - #word) .. " " .. word:upper())
end
for _, s in ipairs(short) do
    if ngx.re.find(s, args.joined, "ijso") then
        ua_candidate(s)
        ua_candidate(s:upper() .. " " .. string.rep("z", 254 - #s))
    end
end
for _, s in ipairs({"plain%41", "test%2541", "%u0041", "中文", "\0", string.rep("z", 256)}) do
    ua_candidate(s)
end

-- 只替换本地副本的正文来源。JSON 解码、百分号解码、规则及 PCRE 都使用真实实现。
local json = require "lib.json"
local text
local load_body = assert(loadfile(conf.RulePath .. "../lib/body.lua"))
setfenv(load_body, setmetatable({ ngx = {
    var = { http_content_type = "application/example+json" },
    req = { read_body = function() end, get_body_data = function() return text end },
} }, { __index = getfenv(1) }))
local body = load_body()
local function compare_json(obj, input, limits, except)
    text = input
    local function inspect()
        local calls, id = 0
        body.init(limits or {}, obj, rules, function(set, value)
            calls = calls + 1
            local hit, rule, rid, excluded = rules.match(set, value, except)
            if hit then id = rid end
            return hit, rule, rid, excluded
        end)
        local hit, rule, kind = body.check()
        return hit, rule, kind, id, calls
    end
    local filter = obj.filter
    obj.filter = nil
    local a, b, c, d = inspect()
    obj.filter = filter
    local x, y, z, id, calls = inspect()
    assert(a == x and b == y and c == z and d == id, "JSON verdict, label or ID changed")
    checks = checks + 1
    return x, calls, id
end
local prefix = '{"pad":"' .. padding .. '",'
local hit, count = compare_json(args, prefix .. '"key":["中文",true,null,"value"]}')
assert(not hit and count == 1, "raw prefilter did not cover unchanged JSON strings")
for _, size in ipairs({255, 256, 257}) do
    local plain = '{"k":"' .. string.rep("x", size - 8) .. '"}'
    local blocked, calls = compare_json(args, plain)
    assert(not blocked and calls == (size < 256 and 3 or 1))
end
local _, _, skipped_id = rules.match(args, "select item from")
local _, _, next_id = rules.match(args, "java.lang")
local allowed = 0
local remaining, _, rid = compare_json(args, prefix .. [["k":["select item from","java.lang"]}]],
    nil, function(_, id)
        if id == skipped_id then allowed = allowed + 1; return true end
    end)
assert(allowed == 2 and remaining and next_id and rid == next_id and rid ~= skipped_id)
for _, sample in ipairs(short) do
    local field = json.encode(sample)
    compare_json(args, prefix .. '"k":' .. field .. '}')
    compare_json(args, prefix .. field .. ':false}')
    compare_json(args, prefix .. '"k":' .. field .. '}', nil, function() return true end)
end
for _, field in ipairs({[["or\t2=2"]], [["\u006aava.lang"]], [["%256aava.lang"]], [["\u00256aava.lang"]]}) do
    assert(compare_json(args, prefix .. '"k":' .. field .. '}'))
    assert(compare_json(args, prefix .. field .. ':0}'))
end
assert(compare_json(args, prefix .. '"v":null}', { json_max_fields = 4 }))
assert(compare_json(args, prefix .. '"v":[1]}', { json_max_depth = 2 }))
assert(not compare_json(args, prefix .. '"v":"a","v":"b"}', { json_max_fields = 5 }))
local extended = rules.load(conf.RulePath, "args")
extended[#extended + 1] = "^local_marker$"
local custom_args = rules.compile(extended, "args")
assert(not rules.ua_filter(ua, custom_args))
assert(compare_json(custom_args, prefix .. '"v":"local_marker"}'))
assert(compare_json(custom_args, prefix .. '"local_marker":0}'))

for _, name in ipairs({"args", "cookie", "user-agent"}) do
    local all = rules.compile(rules.load(conf.RulePath, name), name)
    for _, sample in ipairs({"mobile", "selectable", "中文", "\0", "αβ", "\255", "id=3; lang=en"}) do
        for _, size in ipairs({1, 2, 3, 4, 8, 31, 127, 254, 255, 256, 257}) do
            compare(all, string.rep(sample, math.ceil(size / #sample)):sub(1, size))
        end
    end
end

if conf.native_scan_library then
    local test = rules.compile(rules.load(conf.RulePath,"args"),"args")
    assert(test.filter.long.native and test.filter.short.native)
    local compile = require("lib.native").open(conf.native_scan_library)
    local tokens = {"bash", ";bash", " bash", "class.module", "having", "java.lang", "ab", "bbab", "b ab"}
    local scan = compile(tokens)
    for _, token in ipairs(tokens) do
        for _, value in ipairs({token,token:upper(),(token:gsub(" ", "\t"))}) do
            assert(scan("example "..value.." end") == 1)
            checks = checks + 1
        end
    end
    local phrase = compile({";bash", " bash", "class.module", "java.lang", "having"})
    assert(phrase("Please read the morning news.") == 0)
    local count = 0
    for _, token in ipairs(short) do
        for _, size in ipairs({0, 255, 256, 512, 4096}) do
            compare(test, string.rep("x",size) .. " " .. token)
            count = count + 1
        end
    end
    for _, fail in ipairs({function() return -1 end, function() error("test") end}) do
        for _, size in ipairs({0,512}) do
            local f = size == 0 and test.filter.short or test.filter.long
            f.native = fail
            assert(compare(test, string.rep("x",size) .. " java.lang"))
            assert(f.native == nil)
        end
    end
    assert(count > 0)
end
assert(rules.stats().runtime_errors == 0)
ngx.say("OK ", checks)
