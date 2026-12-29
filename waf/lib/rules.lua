-- lib/rules.lua
-- 正则规则加载与编译。
--
-- 经过核对的规则组先做必要条件检查。其他情况使用原始合并正则，命中时再逐条归因。
-- 规则原文、顺序、ID、例外回调和逐条兜底都由原始规则集决定。

local util = require "lib.util"

local _M = {}

-- i 忽略大小写，j 开启 PCRE JIT，s 让 . 匹配换行，o 编译结果缓存（只编译一次）
local FLAGS = "ijso"

local runtime_errors = 0
local last_error_log_at = -1e20


-- 竖线和双 & 直接回退。分号分支中，命令前必为分号或 \s 空白。
-- 短字段扫描将 ASCII 空白统一为一个空格，其他字符集回退 PCRE。
local commands = { "|", "&&" }
for _, prefix in ipairs({ ";", " " }) do
    for _, cmd in ipairs({ "cat", "ls", "id", "whoami", "uname", "pwd", "wget",
                           "curl", "nc", "bash", "sh", "chmod", "rm" }) do
        commands[#commands + 1] = prefix .. cmd
    end
end

-- 先排除确定不匹配的情形。只接受逐条核对过的完整 PCRE 原文，
-- 不推断自定义表达式，也不用哈希判断相等。任意一条不在表内就整组回到原逻辑。
-- 每行列出任意匹配必含的片段（多个片段之间为“或”），包括所有可选分支。
-- 这里只判断是否需要运行原正则，绝不按片段直接拦截或裁决例外。
-- 数组部分用于长字段，HIGH、NUMBER 在 SIGNAL 中先处理。
-- 短字段默认复用数组。对常见的括号、分号等，short 列出更精确的必要片段。
local HIGH = {}    -- 非 ASCII 字节
local NUMBER = {}  -- 冒号后跟数字
local required = {
    [ [=[\.\./]=] ] = { ".." },
    [ [=[\:\$]=] ] = { "$" },
    [ [=[\$\{]=] ] = { "$" },
    [ [=[select.+(from|limit)]=] ] = { "select" },
    [ [=[(?:(union(.*?)select))]=] ] = { "union" },
    [ [=[\bhaving\b\s*[(\d]]=] ] = { "having" },
    [ [=[sleep\((\s*)(\d*)(\s*)\)]=] ] = { "sleep" },
    [ [=[(?:(?:current_)user|database|schema|connection_id)\s*\(]=] ] = { "(",
        short = { "user", "database", "schema", "connection_id" } },
    [ [=[(?:etc\/\W*passwd)]=] ] = { "etc/" },
    [ [=[group\s+by.+\(]=] ] = { "group" },
    [ [=[(?:define|eval|file_get_contents|include|require|require_once|shell_exec|phpinfo|system|passthru|preg_\w+|execute|echo|print|print_r|var_dump|(fp)open|showmodaldialog)\(]=] ] = { "(",
        short = { "define", "eval", "file_get_contents", "include", "require", "shell_exec",
                  "phpinfo", "system", "passthru", "preg_", "execute", "echo(", "print",
                  "var_dump", "fpopen", "showmodaldialog" } },
    [ [=[java\.lang]=] ] = { "java.lang" },
    [ [=[\<(iframe|script|body|img|layer|div|meta|style|base|object|input)]=] ] = { "<" },
    [ [=[\b(?:alert|confirm|prompt)[\s/*]*(?:/\*[^*/]{0,500}\*/[\s/*]*){0,64}\(]=] ] = { "lert", "confirm", "prompt" },
    [ [=[<(?:svg|math|details)(?:[\s/>])]=] ] = { "<" },
    [ [=[\bon(?:error|load|click|toggle|animationstart|animationend|transitionend|mouseover|focus)\s*=]=] ] = { "onerror", "onload", "onclick", "ontoggle", "onanimation", "ontransition", "onmouseover", "onfocus" },
    -- 两个分支都必须出现 or 或 and，后者取后缀 nd。
    [ [=[(\b(or|and)\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+|['"]\s*(or|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+)]=] ] = { "or", "nd",
        short = { "or ", "nd " } },  -- 两个分支的连接词后都要求空白
    [ [=[['"]\s*(--|#|/\*)]=] ] = { "--", "#", "/*" },
    [ [=[;\s*(select|insert|update|delete|drop|alter|create|exec|execute|declare)\b]=] ] = { ";",
        short = { "select", "insert", "update", "delete", "drop", "alter", "create", "exec", "declare" } },
    [ [=[\b(waitfor\s+delay|pg_sleep|benchmark)\s*[('"]]=] ] = { "waitfor", "pg_sleep", "benchmark" },
    [ [=[(\{\{[^{}]{1,120}\}\}|\{%[^{}]{1,120}%\}|<%=[^%]{1,120}%>)]=] ] = { "{{", "%" },
    [ [=[(class\.module\.classLoader|jndi:(ldap|rmi|dns|iiop))]=] ] = { "class.module", "jndi:" },
    [ [=[(rO0AB|O:\d+:"|a:\d+:\{)]=] ] = { "ro0ab", NUMBER, short = { "ro0ab", "o:", "a:" } },
    [ [[\b(php|phar|expect|zip)://]] ] = { [[://]], short = { [[php://]], [[phar://]], [[expect://]], [[zip://]] } },
    [ [=[(%0d%0a|%0a|%0d)\s*(set-cookie|location|content-type|content-length|http/)]=] ] = { "%" },
    [ [=[\.\.[\\/]]=] ] = { ".." },
    [ [=[(win\.ini|boot\.ini)]=] ] = { ".ini" },
    [ [=[(;|\||&&|\|\|)\s*(cat|ls|id|whoami|uname|pwd|wget|curl|nc|bash|sh|chmod|rm)\b]=] ] = { ";", "|", "&&", short = commands },
    [ [=[`\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|rm)\b[^`]*`]=] ] = { "`" },
    [ [=[%(c0|c1)%|%e0%8|%f0%8|[\xc0-\xc1]|\xe0[\x80-\x9f]|\xf0[\x80-\x8f]]=] ] = { "%", HIGH },
}

-- 大小写折叠仅用于纯 ASCII。含 NUL、非 ASCII 及预筛出错均使用完整正则。
local SIGNAL = [=[[\x00\x80-\xff]|:\d]=]
local MIN_SCAN = 256

-- 此条仅由非空 ASCII 字面量组成，每个分支至少三个字节。只认完整原文。
local UA = [[(HTTrack|Nikto|nmap|masscan|zmap|zgrab|dirbuster|gobuster|feroxbuster|dirsearch|wfuzz|ffuf|nuclei|httpx|whatweb|wafw00f|wpscan|joomscan|droopescan|acunetix|nessus|openvas|appscan|netsparker|w3af|arachni|commix|havij|pangolin|hydra|medusa|patator|xray|vulmap|afrog|libwww|PycURL|sqlmap|sqln|z-grab|grabber|harvest|paros|webinspect|zaproxy|zmeu|httperf|bench| SF/)]]

-- 短字段只扫一遍。每个必要片段保留至多四个连续字节；缩短只会
-- 增加回退 PCRE 的次数。用最后两字节索引，再向前核对一到两个字节。
local function short_filter(tokens)
    local fold, suffix = {}, {}
    for b = 1, 127 do
        fold[b] = b >= 65 and b <= 90 and b + 32 or b
    end
    for b = 9, 13 do fold[b] = 32 end
    for _, token in ipairs(tokens) do
        local pos = math.max(1, math.floor((#token - 1) / 2))
        local a, b, c, d = token:byte(pos, pos + 3)
        if not b then
            fold[a] = nil  -- 单字节信号和 NUL、非 ASCII 一样直接回退
        elseif not c then
            suffix[a * 128 + b] = true
        else
            local key = d and c * 128 + d or b * 128 + c
            if suffix[key] ~= true then
                suffix[key] = suffix[key] or {}
                suffix[key][d and a * 128 + b or a] = true
            end
        end
    end
    return { fold = fold, suffix = suffix }
end

local function short_possible(filter, text)
    local fold, suffix = filter.fold, filter.suffix
    local prev, a, b = 0, 0, 0
    for i = 1, #text do
        local c = fold[string.byte(text, i)]
        if not c then return true end
        local before = suffix[b * 128 + c]
        if before and (before == true or before[a] or before[prev * 128 + a]) then
            return true
        end
        prev, a, b = a, b, c
    end
    return false
end

local function build_filter(valid, namespace)
    if namespace == "user-agent" and #valid == 1 and valid[1] == UA then
        local branches = {}
        for word in UA:gmatch("[^()|]+") do
            branches[#branches + 1] = word:gsub("[A-Z]", function(c)
                return string.char(c:byte() + 32)
            end)
        end
        return { short = short_filter(branches) }
    end
    if namespace ~= "args" and namespace ~= "cookie" then
        return nil
    end
    local short = {}
    local tokens, seen = {}, { [HIGH] = true, [NUMBER] = true }
    for i = 1, #valid do
        local group = required[valid[i]]
        if not group then
            return nil
        end
        for _, token in ipairs(group.short or group) do
            if token ~= HIGH then
                short[#short + 1] = token
            end
        end
        for _, token in ipairs(group) do
            if not seen[token] then
                tokens[#tokens + 1] = token
                seen[token] = true
            end
        end
    end
    -- 少量规则直接交给 PCRE，避免扫描成本超过原始匹配。
    if #valid >= 16 then tokens.short = short_filter(short) end
    return tokens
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

local function possible(tokens, subject)
    local ok, from, to, err = pcall(ngx.re.find, subject, SIGNAL, FLAGS)
    err = err or (from == nil and type(to) == "string" and to or nil)
    if not ok or err then
        record_runtime_error(SIGNAL, err or from)
        return true
    end
    if from then
        return true
    end
    local text = string.lower(subject)
    for i = 1, #tokens do
        if string.find(text, tokens[i], 1, true) then
            return true
        end
    end
    return false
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
        filter = joined and build_filter(valid, namespace),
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
        local filter = obj.filter
        if filter then
            if #subject < MIN_SCAN and filter.short then
                local ok, maybe = pcall(short_possible, filter.short, subject)
                if not ok then
                    record_runtime_error(obj.joined, maybe)
                elseif not maybe then
                    return false, nil
                end
            elseif #subject >= MIN_SCAN and #filter > 0 and not possible(filter, subject) then
                return false, nil
            end
        end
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
