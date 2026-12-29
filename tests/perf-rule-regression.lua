-- 只检查预筛与完整匹配之间的调用顺序。桩不模拟 PCRE 语法。
local saved_ngx = ngx
local saved_util = package.loaded["lib.util"]

local function run()
    -- 单独实例避免测试产生的错误次数和日志节流状态影响主测试。
    local rules = assert(loadfile("waf/lib/rules.lua"))()
    local signal = [=[[\x00\x80-\xff]|:\d]=]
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

    local calls, labels, signal_result, match_all, reject_joined
    local function find(subject, pattern)
        if subject == "" then
            if reject_joined and pattern == reject_joined then
                return nil, nil, "mock compile error"
            end
            return nil
        end
        calls[#calls + 1] = labels[pattern] or "?"
        if pattern == signal then
            if signal_result == "throw" then error("mock exception") end
            if signal_result == "error" then return nil, nil, "mock error" end
            if signal_result == "legacy" then return nil, "mock error" end
            if signal_result == "hit" then return 1, 1 end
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
        local hit, rule, id = rules.match(obj, text, allow)
        local trace = table.concat(calls)
        assert(trace == expected, "预期调用 " .. expected .. "，实际 " .. trace)
        assert(hit == (index ~= nil), "预筛改变了判定")
        if index then
            assert(rule == obj.list[index] and id == obj.ids[index], "规则归因或 ID 不符")
        else
            assert(rule == nil and id == nil)
        end
    end

    -- S 表示预筛，J 表示合并正则，1、2 表示逐条归因。
    local obj = rules.compile(lines, "args")
    local text = string.rep("q", 256)
    check(obj, text:sub(2), "J")
    check(obj, text, "S")
    check(rules.compile(lines, "cookie"), text, "S")
    check(obj, text .. "JAVA.LANG", "SJ")
    check(rules.compile({ first, "custom" }, "args"), text, "J")
    check(rules.compile(lines, "url"), text, "J")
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

    reject_joined = obj.joined
    local fallback = rules.compile(lines, "args")
    assert(not fallback.joined and #fallback.rejected == 1)
    check(fallback, text, "1", 1)

    local function allow_first(rule, id, index)
        assert(rule == obj.list[index] and id == obj.ids[index])
        calls[#calls + 1] = "A" .. index
        return index == 1
    end
    check(obj, text .. "GROUP", "SJ1A12A2", 2, allow_first)
    assert(errors == 20)
end

local ok, err = pcall(run)
ngx, package.loaded["lib.util"] = saved_ngx, saved_util
if not ok then error(err, 0) end
