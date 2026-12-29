-- 单独加载模块，验证短字段的调用轨迹、异常回退及例外，不依赖 PCRE 桩的语法。
local saved = ngx

local function test()
    local calls, errors, logs, checks = 0, 0, 0, 0
    local dict = {}
    function dict:incr(key, n)
        assert(key == "regex:errors" and n == 1)
        errors = errors + n
    end
    function dict:get(key)
        assert(key == "regex:errors")
        return errors
    end
    ngx = {
        shared = { waf_stats = dict }, now = function() return 100 end,
        ERR = 4, log = function() logs = logs + 1 end,
        re = { find = function(subject)
            if subject ~= "" then
                calls = calls + 1
                return 1, 1
            end
        end },
    }
    local rules = assert(loadfile("waf/lib/rules.lua"))()
    local lines = {}
    for i = 1, 16 do lines[i] = [[java\.lang]] end
    local obj = rules.compile(lines, "args")
    assert(obj.filter.short and obj.joined)
    local function expect(text, count)
        calls = 0
        local hit, rule, id = rules.match(obj, text)
        assert(calls == count and hit == (count > 0))
        if hit then assert(rule == obj.list[1] and id == obj.ids[1]) end
        checks = checks + 1
    end

    expect("abc", 0)
    expect(string.rep("q", 255), 0)
    expect("jAvA.LaNG", 2)
    for b = 0, 255 do
        if b == 0 or b > 127 then expect("ab" .. string.char(b) .. "x", 2) end
    end
    assert(logs == 0 and errors == 0)

    -- 预筛自身异常必须计入共享错误；走合并正则、归因及例外回调。
    obj.filter.short = {}
    expect("abc", 2)
    calls = 0
    local next_index = 1
    local hit, rule, id = rules.match(obj, "abc", function(pattern, rid, i)
        assert(i == next_index and pattern == obj.list[i] and rid == obj.ids[i])
        next_index = i + 1
        return i == 1
    end)
    assert(hit and rule == obj.list[2] and id == obj.ids[2] and next_index == 3 and calls == 3)
    assert(rules.stats().runtime_errors == 2 and logs == 1)
    assert(rules.ua_possible({}, "normal client"), "UA 联合预筛异常仍需执行原检查")
    assert(rules.stats().runtime_errors == 3 and logs == 1)
    print("OK   " .. checks .. " short-filter traces passed")
end

local ok, err = pcall(test)
ngx = saved
if not ok then error(err, 0) end
