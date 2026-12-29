-- 在隔离 OpenResty 实例中使用真实 PCRE 对比预筛与原始路径的处置、规则和 ID。
local rules = require "lib.rules"
local conf = require "config"
local checks = 0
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
}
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

for _, name in ipairs({"args", "cookie"}) do
    local lines = rules.load(conf.RulePath, name)
    local all = rules.compile(lines, name)
    assert(all.filter and all.joined and #all.rejected == 0, name)
    for i, pattern in ipairs(lines) do
        local one = rules.compile({pattern}, name)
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
        for _, chunk in ipairs({"ABC123", "中文", "mixed-case", "abc\0", "red green blue "}) do
            local text = string.rep(chunk, math.ceil(size / #chunk)):sub(1, size)
            compare(all, text)
            compare(all, text .. " select x from")
        end
    end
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

local function check_short(one, all, sample)
    local upper = sample:upper()
    local tail = string.rep("f", 254 - #sample)
    for _, text in ipairs({sample, upper .. " " .. tail, tail .. " " .. upper}) do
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
        local covered = false
        for _, sample in ipairs(short) do
            if ngx.re.find(sample, pattern, "ijso") then
                assert(not sample:lower():find(fragment, 1, true))
                check_short(one, all, sample)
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
    check_short(ua, ua, branch)
    assert(compare(ua, branch:lower()))
end
local custom = rules.compile({ua.list[1], "other_client"}, "user-agent")
assert(not custom.filter and compare(custom, "other_client"))

for _, name in ipairs({"args", "cookie", "user-agent"}) do
    local all = rules.compile(rules.load(conf.RulePath, name), name)
    for _, sample in ipairs({"mobile", "selectable", "中文", "\0", "αβ", "\255", "id=3; lang=en"}) do
        for _, size in ipairs({1, 2, 3, 4, 8, 31, 127, 254, 255, 256, 257}) do
            compare(all, string.rep(sample, math.ceil(size / #sample)):sub(1, size))
        end
    end
end

assert(rules.stats().runtime_errors == 0)
ngx.say("OK ", checks)
