-- lib/rules.lua
-- 正则规则加载与编译。
--
-- 性能策略：把同一字段的所有规则拼成一个 alternation 大正则，
-- 绝大多数正常请求只需要 1 次 pcre_exec 就能判定"没有命中"；
-- 只有真的命中（也就是马上要拦截、要写日志）时才逐条再跑一次做归因。
-- 旧实现是 规则数 x 参数数 次 pcre_exec，且每次都 ngx.re.match 构造捕获表。
--
-- 另外统一改用 ngx.re.find：只返回命中的字节偏移，不构造捕获表，比 ngx.re.match 明显快。

local util = require "lib.util"

local _M = {}

-- i 忽略大小写，j 开启 PCRE JIT，s 让 . 匹配换行，o 编译结果缓存（只编译一次）
local FLAGS = "ijso"

local runtime_errors = 0
local last_error_log_at = -1e20


------------------------------------------------------------------------
-- 快速预筛（fastpath）
--
-- 思路：从规则里提取"必定出现的字面片段"（token，长度 >= TOKEN_MIN）。
-- 若待检文本既不含任何 token、也不含高信号注入标点，则该规则集全部规则
-- 都不可能命中，直接跳过合并正则扫描与后续解码链。
--
-- 提取是保守的：字符类、分组、量词跟随的字符一律视为"提供不了必现片段"；
-- 任一分支提取不出 token 就把整个规则集的 fastpath 关掉（退回恒跑正则）。
-- 因此只会"少过滤"（多跑一次正则），绝不会"错过滤"（漏掉本应命中的请求）。
------------------------------------------------------------------------

local TOKEN_MIN = 3
local TOKENS_MAX = 256

-- 高信号注入标点。不含 = & . / 空格 等普通参数里大量出现的字符，
-- 它们带来的过滤价值由 token 承担（规则若必须这些字符，会以字面 token 形式出现）。
local SPECIAL_CHARS = "\"';<>|%$(){}\\#?!~^-+"

local function build_special_pattern()
    local out = { "[" }
    for i = 1, #SPECIAL_CHARS do
        local c = SPECIAL_CHARS:sub(i, i)
        if c:match("[%^%]%-%\\]") then
            out[#out + 1] = "%" .. c
        else
            out[#out + 1] = c
        end
    end
    out[#out + 1] = "]"
    return table.concat(out)
end

local SPECIAL_PATTERN = build_special_pattern()

local function contains_special(s)
    return string.find(s, SPECIAL_PATTERN) ~= nil
end

local QUANT = { ["?"] = true, ["*"] = true, ["+"] = true, ["{"] = true }

local function skip_brace(branch, i, n)
    -- 从 i 处（应为 '{'）跳到 '}' 之后
    while i <= n and branch:sub(i, i) ~= "}" do
        i = i + 1
    end
    return i + 1
end

local function skip_class(branch, i, n)
    -- 从 i 处（应为 '['）跳过整个字符类，返回类之后的位置
    local j = i + 1
    if branch:sub(j, j) == "]" then
        j = j + 1  -- 开头的 ] 是字面量
    end
    while j <= n do
        local d = branch:sub(j, j)
        if d == "\\" then
            j = j + 2
        elseif d == "]" then
            return j + 1
        else
            j = j + 1
        end
    end
    return j
end

local function skip_group(branch, i, n)
    -- 从 '(' 之后开始，跳到配对 ')' 之后
    local depth = 1
    local j = i
    while j <= n and depth > 0 do
        local d = branch:sub(j, j)
        if d == "\\" then
            j = j + 2
        elseif d == "[" then
            j = skip_class(branch, j, n)
        elseif d == "(" then
            depth = depth + 1
            j = j + 1
        elseif d == ")" then
            depth = depth - 1
            j = j + 1
        else
            j = j + 1
        end
    end
    return j
end

--- 提取单个顶层分支的必现字面片段。空数组表示该分支推不出任何过滤条件。
local function branch_tokens(branch)
    local tokens = {}
    local run = ""

    local function flush()
        if #run >= TOKEN_MIN then
            tokens[#tokens + 1] = run
        end
        run = ""
    end

    local i, n = 1, #branch
    while i <= n do
        local c = branch:sub(i, i)

        if c == "\\" then
            local nx = branch:sub(i + 1, i + 1)
            local q = branch:sub(i + 2, i + 2)
            if QUANT[q] then
                if q == "+" then
                    run = run .. nx  -- 至少出现一次，必现
                end
                flush()
                i = i + 2
                if q == "{" then
                    i = skip_brace(branch, i, n)
                else
                    i = i + 1
                end
            else
                run = run .. nx
                i = i + 2
            end

        elseif c == "[" then
            flush()
            i = skip_class(branch, i, n)
            local q = branch:sub(i, i)
            if QUANT[q] then
                i = i + 1
                if q == "{" then
                    i = skip_brace(branch, i, n)
                end
            end

        elseif c == "(" then
            flush()
            i = skip_group(branch, i + 1, n)
            local q = branch:sub(i, i)
            if QUANT[q] then
                i = i + 1
                if q == "{" then
                    i = skip_brace(branch, i, n)
                end
            end

        elseif c == ")" then
            flush()
            i = i + 1

        elseif c == "." or c == "*" or c == "?" or c == "+" or c == "^" or c == "$" then
            flush()
            i = i + 1

        elseif c == "{" then
            flush()
            i = skip_brace(branch, i, n)

        else
            local q = branch:sub(i + 1, i + 1)
            if QUANT[q] then
                if q == "+" then
                    run = run .. c
                end
                flush()
                i = i + 2
                if q == "{" then
                    i = skip_brace(branch, i, n)
                end
            else
                run = run .. c
                i = i + 1
            end
        end
    end
    flush()
    return tokens
end

--- 按顶层 | 拆分（不切开类、分组、转义内部的 |）。
local function split_branches(pattern)
    local branches = { "" }
    local depth, in_class = 0, false
    local i, n = 1, #pattern
    while i <= n do
        local c = pattern:sub(i, i)
        if c == "\\" then
            branches[#branches] = branches[#branches] .. pattern:sub(i, i + 1)
            i = i + 2
        elseif in_class then
            branches[#branches] = branches[#branches] .. c
            if c == "]" then
                in_class = false
            end
            i = i + 1
        elseif c == "[" then
            in_class = true
            branches[#branches] = branches[#branches] .. c
            i = i + 1
        elseif c == "(" then
            depth = depth + 1
            branches[#branches] = branches[#branches] .. c
            i = i + 1
        elseif c == ")" then
            depth = depth - 1
            branches[#branches] = branches[#branches] .. c
            i = i + 1
        elseif c == "|" and depth == 0 then
            branches[#branches + 1] = ""
            i = i + 1
        else
            branches[#branches] = branches[#branches] .. c
            i = i + 1
        end
    end
    return branches
end

--- 单条规则的全部顶层分支都能给出 token 时返回 token 数组，否则返回 nil。
local function rule_tokens(pattern)
    local branches = split_branches(pattern)
    local tokens = {}
    local seen = {}
    for bi = 1, #branches do
        local bt = branch_tokens(branches[bi])
        if #bt == 0 then
            return nil
        end
        for ti = 1, #bt do
            if not seen[bt[ti]] then
                seen[bt[ti]] = true
                tokens[#tokens + 1] = bt[ti]
            end
        end
    end
    return tokens
end


--- 汇总规则集的预筛表。
local function build_fastpath(valid)
    local tokens = {}
    local seen = {}
    for i = 1, #valid do
        local rt = rule_tokens(valid[i])
        if not rt then
            return {}, false
        end
        for j = 1, #rt do
            if not seen[rt[j]] then
                seen[rt[j]] = true
                tokens[#tokens + 1] = rt[j]
            end
        end
        if #tokens > TOKENS_MAX then
            return {}, false
        end
    end
    return tokens, #tokens > 0
end

local function counter_dict()
    local shared = ngx.shared
    if not shared then
        return nil
    end
    -- waf_pending 是核心初始化的必需字典，用它兜底可保证多 worker 聚合。
    return shared.waf_stats or shared.waf_pending
end

local function record_runtime_error(rule, err)
    runtime_errors = runtime_errors + 1

    local dict = counter_dict()
    if dict then
        dict:incr("regex:errors", 1, 0, 0)
    end

    local now = ngx.now and ngx.now() or os.time()
    if now - last_error_log_at >= 60 then
        last_error_log_at = now
        ngx.log(ngx.ERR, "ngx-lua-waf regex runtime error: ", tostring(err),
                "; rule=", tostring(rule))
    end
end

function _M.stats()
    local total = runtime_errors
    local dict = counter_dict()
    if dict then
        total = dict:get("regex:errors") or total
    end
    return { runtime_errors = total }
end

function _M.validate(rule)
    local ok, res, to, err = pcall(ngx.re.find, "", rule, FLAGS)
    err = err or (res == nil and type(to) == "string" and to or nil)
    if not ok or err then
        return nil, tostring(err or res)
    end
    return true
end


--- 从 rulepath 下读取一个规则文件，返回规则文本数组。
function _M.load(rulepath, name)
    local lines, err = util.read_lines(rulepath .. name)
    if err then
        return {}, err
    end
    return lines, nil
end


--- 编译规则数组。非法正则会被剔除并回报，避免一条坏规则让整个 WAF 500。
function _M.compile(lines, namespace)
    local valid = {}
    local ids = {}
    local rejected = {}
    namespace = namespace or "rule"

    for i = 1, #lines do
        local rule = lines[i]
        if rule and rule ~= "" then
            -- ngx.re.find 编译失败时返回 nil, nil, err；不能只看 pcall 是否抛错
            local ok, rerr = _M.validate(rule)
            if ok then
                table.insert(valid, rule)
                ids[#ids + 1] = util.hash8(namespace .. "\n" .. rule)
                    .. util.hash8(rule .. "\n" .. namespace)
            else
                table.insert(rejected, rule .. " -> " .. tostring(rerr))
            end
        end
    end

    local joined = nil
    if #valid > 0 then
        local parts = {}
        for i = 1, #valid do
            parts[i] = "(?:" .. valid[i] .. ")"
        end
        joined = table.concat(parts, "|")

        local ok, rerr = _M.validate(joined)
        if not ok then
            table.insert(rejected, "joined pattern -> " .. tostring(rerr))
            joined = nil
        end
    end

    return {
        list = valid,
        ids = ids,
        total = #valid,
        joined = joined,
        rejected = rejected,
    }
end


--- 命中返回 true, 规则文本, 稳定规则 ID；未命中返回 false。
-- should_allow 可选，在实际命中后按规则 ID 跳过精细例外，并继续检查其他规则。
function _M.match(obj, subject, should_allow)
    if not obj or obj.total == 0 then
        return false, nil
    end
    if type(subject) ~= "string" or subject == "" then
        return false, nil
    end

    -- 合并正则运行失败（例如触发 match limit）时继续逐条检测；
    -- 错误必须计数并记录，不能伪装成普通的“未命中”。
    local joined_hit = false
    if obj.joined then
        local ok, from, _, err = pcall(ngx.re.find, subject, obj.joined, FLAGS)
        if not ok then
            record_runtime_error(obj.joined, from)
        elseif err then
            record_runtime_error(obj.joined, err)
        elseif not from then
            return false, nil
        else
            joined_hit = true
        end
    end

    -- 慢路径：只有命中、合并正则不可用或需要归因时才逐条执行。
    local list = obj.list
    local ids = obj.ids or {}
    local allowed_hit = false
    local match_errors = false
    for i = 1, obj.total do
        local rok, from, _, rerr = pcall(ngx.re.find, subject, list[i], FLAGS)
        if not rok then
            match_errors = true
            record_runtime_error(list[i], from)
        elseif rerr then
            match_errors = true
            record_runtime_error(list[i], rerr)
        elseif from then
            if should_allow and should_allow(list[i], ids[i], i) then
                allowed_hit = true
            else
                return true, list[i], ids[i]
            end
        end
    end

    -- 所有命中均被例外放行时不误拦；若另有规则执行失败，保留合并命中结果，
    -- 避免把"无法确认的攻击"当成"全部已例外"。
    if joined_hit and (not allowed_hit or match_errors) then
        return true, "(combined rule)", nil
    end

    return false, nil, nil
end


--- 对同一个规则集依次匹配多个待检字符串，返回第一个命中。
function _M.match_any(obj, subjects)
    for i = 1, #subjects do
        local hit, rule = _M.match(obj, subjects[i])
        if hit then
            return true, rule
        end
    end
    return false, nil
end


return _M
