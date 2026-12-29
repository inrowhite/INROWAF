-- 只检查预筛与完整匹配之间的调用顺序。桩不模拟 PCRE 语法。
local saved_ngx = ngx
local saved_util = package.loaded["lib.util"]

local function run()
    -- 单独实例避免测试产生的错误次数和日志节流状态影响主测试。
    local rules = assert(loadfile("waf/lib/rules.lua"))()
    local signal = [[\.lang|\(]]
    local first, second = [[java\.lang]], [[group\s+by.+\(]]
    local lines = { first, second }
    local errors, logs = 17, 0
    local dict = {}
    function dict:get(key)
        assert(key == "regex:errors")
        return errors
    end
    function dict:incr(key, n)
        assert(key == "regex:errors" and n == 1)
        errors = errors + n
        return errors
    end

    local calls, labels, signal_result, match_all, reject_pattern, fail_unicode
    local function find(subject, pattern)
        if subject == "" then
            if pattern == reject_pattern then
                return nil, nil, "mock compile error"
            end
            return nil
        end
        calls[#calls + 1] = labels[pattern] or "?"
        if fail_unicode and subject:byte() >= 128 and not labels[pattern] then
            return nil, nil, "mock error"
        elseif pattern == signal then
            if signal_result == "throw" then error("mock exception") end
            if signal_result == "error" then return nil, nil, "mock error" end
            if signal_result == "legacy" then return nil, "mock error" end
            if signal_result == "hit" or subject:find("JAVA.LANG", 1, true) then return 1, 1 end
        elseif match_all then
            return 1, 1
        end
        return nil
    end
    ngx = {
        re = { find = find }, shared = { waf_stats = dict },
        now = function() return 100 end, ERR = 4,
        log = function() logs = logs + 1 end,
    }

    local function check(obj, text, expected, index, allow)
        calls = {}
        labels = { [signal] = "S", [first] = "1", [second] = "2" }
        if obj.joined then labels[obj.joined] = "J" end
        local hit, rule, id, excluded = rules.match(obj, text, allow)
        local trace = table.concat(calls)
        assert(trace == expected, "预期调用 " .. expected .. "，实际 " .. trace)
        assert((excluded == true) == (trace == "S" and #obj.rejected == 0),
               "只有预筛明确排除全部候选时才能复用原文结果")
        assert(hit == (index ~= nil), "预筛改变了判定")
        if index then
            assert(rule == obj.list[index] and id == obj.ids[index], "规则归因或 ID 不符")
        else
            assert(rule == nil and id == nil)
        end
    end

    -- S 表示预筛，J 表示合并正则，1、2 表示逐条归因。
    local obj = rules.compile(lines, "args")
    assert(obj.filter.long.symbols == signal)
    local text = string.rep("q", 256)
    check(obj, text:sub(2), "J")
    check(obj, text, "S")
    check(obj, text .. "\0", "J")
    check(rules.compile(lines, "cookie"), text, "S")
    check(obj, text .. "JAVA.LANG", "SJ")
    check(rules.compile({ first, "custom" }, "args"), text, "J")
    check(rules.compile(lines, "url"), text, "J")
    reject_pattern = "invalid"
    check(rules.compile({first, second, "invalid"}, "args"), text, "S")
    reject_pattern = signal
    local plain = rules.compile(lines, "args")
    assert(not plain.filter and plain.joined and #plain.rejected == 0)
    check(plain, text, "J")
    reject_pattern = nil
    signal_result = "hit"
    check(obj, text, "SJ")
    assert(errors == 17 and logs == 0)

    -- 预筛异常不能当作未命中。三种错误形式都要计数，日志仍按分钟节流。
    match_all = true
    for _, result in ipairs({ "throw", "error", "legacy" }) do
        signal_result = result
        local before = errors
        check(obj, text, "SJ1", 1)
        assert(rules.stats().runtime_errors == before + 1, result)
    end
    assert(logs == 1)
    signal_result = nil

    reject_pattern = obj.joined
    local fallback = rules.compile(lines, "args")
    assert(not fallback.joined and #fallback.rejected == 1)
    check(fallback, text, "1", 1)

    local function allow_first(rule, id, index)
        assert(rule == obj.list[index] and id == obj.ids[index])
        calls[#calls + 1] = "A" .. index
        return index == 1
    end
    signal_result = "hit"
    check(obj, text .. "GROUP BY item(", "SJ1A12A2", 2, allow_first)
    assert(errors == 20)
    fail_unicode = true
    check(obj, string.rep("中", 100), "?J1", 1)
    assert(errors == 21)

    -- 次级条件在前提成立时才检查。任何一层报错都必须执行合并正则并逐条归因。
    local group = rules.compile({
        [[select.+(from|limit)]], [=[\bhaving\b\s*[(\d]]=],
        [=[\bon(?:error|load|click|toggle|animationstart|animationend|transitionend|mouseover|focus)\s*=]=],
    }, "args")
    local long = group.filter.long
    local fail, selected
    ngx.re.find = function(_, pattern)
        calls[#calls + 1] = labels[pattern] or "?"
        if pattern == fail then return nil, nil, "mock error" end
        if pattern == group.joined or pattern == group.list[1] or (pattern == "select" and selected) then
            return 1, 1
        end
    end
    local function trace(value, expected, fault)
        calls, fail = {}, fault
        labels = { [long.words] = "W", select = "S", [long.sql] = "Q", [long.comparison] = "C",
                   [group.joined] = "J", [group.list[1]] = "1" }
        local before = errors
        local hit, _, id, excluded = rules.match(group, value)
        assert(table.concat(calls) == expected)
        assert((excluded == true) == (fault == nil))
        assert(hit == (fault ~= nil) and id == (fault and group.ids[1] or nil))
        assert(errors == before + (fault and 1 or 0))
    end
    trace(text, "WS")
    trace(text .. "=", "WSC")
    selected = true
    trace(text, "WSQ")
    trace(text, "WJ1", long.words)
    trace(text, "WSJ1", "select")
    trace(text, "WSQJ1", long.sql)
    trace(text .. "=", "WSQCJ1", long.comparison)
end

local ok, err = pcall(run)
ngx, package.loaded["lib.util"] = saved_ngx, saved_util
if not ok then error(err, 0) end
