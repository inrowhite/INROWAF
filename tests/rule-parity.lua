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
assert(rules.stats().runtime_errors == 0)
ngx.say("OK ", checks)
