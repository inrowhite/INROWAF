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

-- 已核对的规则中只有这一条能匹配纯非 ASCII 字节。复用原式，保留字节级检查。
local OVERLONG = [=[%(c0|c1)%|%e0%8|%f0%8|[\xc0-\xc1]|\xe0[\x80-\x9f]|\xf0[\x80-\x8f]]=]
local ASCII_OR_OVERLONG = [=[[\x00-\x7f]|]=] .. OVERLONG

-- 先排除确定不匹配的情形。只接受逐条核对过的完整 PCRE 原文，
-- 不推断自定义表达式，也不用哈希判断相等。任意一条不在表内就整组回到原逻辑。
-- 数组列出短字段必含的片段（或关系）。long 是长字段必含的 PCRE 子模式，
-- 省略时直接使用该条原文。两者都只能排除未命中，不能据此拦截或裁决例外。
-- 以符号开头的模式和单词分组，减少普通字母触发的分支尝试。只有两组另有前提：
-- sql 必须包含 select，comparison 必须包含等号。
local required = {
    [ [=[\.\./]=] ] = { "..", long = [[\.\.]] },
    [ [=[\:\$]=] ] = { "$", long = [[\$]] },
    [ [=[\$\{]=] ] = { "$", long = [[\$]] },
    [ [=[select.+(from|limit)]=] ] = { "select", long = "from|limit", bucket = "sql" },
    [ [=[(?:(union(.*?)select))]=] ] = { "union", long = "union", bucket = "sql" },
    [ [=[\bhaving\b\s*[(\d]]=] ] = { "having", long = "having", bucket = "words" },
    [ [=[sleep\((\s*)(\d*)(\s*)\)]=] ] = { "sleep", long = [[\(]] },
    [ [=[(?:(?:current_)user|database|schema|connection_id)\s*\(]=] ] = {
        "user", "database", "schema", "connection_id", long = [[\(]] },
    [ [=[(?:etc\/\W*passwd)]=] ] = { "etc/", long = "passwd", bucket = "words" },
    [ [=[group\s+by.+\(]=] ] = { "group", long = [[\(]] },
    [ [=[(?:define|eval|file_get_contents|include|require|require_once|shell_exec|phpinfo|system|passthru|preg_\w+|execute|echo|print|print_r|var_dump|(fp)open|showmodaldialog)\(]=] ] = {
        "define", "eval", "file_get_contents", "include", "require", "shell_exec",
        "phpinfo", "system", "passthru", "preg_", "execute", "echo(", "print",
        "var_dump", "fpopen", "showmodaldialog", long = [[\(]] },
    [ [=[java\.lang]=] ] = { "java.lang", long = [[\.lang]] },
    [ [=[\<(iframe|script|body|img|layer|div|meta|style|base|object|input)]=] ] = { "<", long = "<" },
    [ [=[\b(?:alert|confirm|prompt)[\s/*]*(?:/\*[^*/]{0,500}\*/[\s/*]*){0,64}\(]=] ] = { "lert", "confirm", "prompt", long = [[\(]] },
    [ [=[<(?:svg|math|details)(?:[\s/>])]=] ] = { "<", long = "<" },
    [ [=[\bon(?:error|load|click|toggle|animationstart|animationend|transitionend|mouseover|focus)\s*=]=] ] = {
        "onerror", "onload", "onclick", "ontoggle", "onanimation", "ontransition", "onmouseover", "onfocus",
        bucket = "comparison" },
    -- 两个分支都必须出现 or 或 and，后者取后缀 nd。
    [ [=[(\b(or|and)\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+|['"]\s*(or|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+)]=] ] = {
        "or ", "nd ", long = [[(?:or|nd)\s]], bucket = "comparison" },
    [ [=[['"]\s*(--|#|/\*)]=] ] = { "--", "#", "/*", long = [[--|#|/\*]] },
    [ [=[;\s*(select|insert|update|delete|drop|alter|create|exec|execute|declare)\b]=] ] = {
        "select", "insert", "update", "delete", "drop", "alter", "create", "exec", "declare", statement = true },
    [ [=[\b(waitfor\s+delay|pg_sleep|benchmark)\s*[('"]]=] ] = {
        "waitfor", "pg_sleep", "benchmark", long = "waitfor|pg_sleep|benchmark", bucket = "words" },
    [ [=[(\{\{[^{}]{1,120}\}\}|\{%[^{}]{1,120}%\}|<%=[^%]{1,120}%>)]=] ] = { "{{", "%", long = [[\{\{|\{%|<%=]] },
    [ [=[(class\.module\.classLoader|jndi:(ldap|rmi|dns|iiop))]=] ] = {
        "class.module", "jndi:", long = [[class\.module|jndi:]], bucket = "words" },
    [ [=[(rO0AB|O:\d+:"|a:\d+:\{)]=] ] = { "ro0ab", "o:", "a:", long = [=[ro0ab|:\d+:["{]]=], bucket = "words" },
    [ [[\b(php|phar|expect|zip)://]] ] = { [[php://]], [[phar://]], [[expect://]], [[zip://]], long = [[://]] },
    [ [=[(%0d%0a|%0a|%0d)\s*(set-cookie|location|content-type|content-length|http/)]=] ] = { "%", long = [=[%0[ad]]=] },
    [ [=[\.\.[\\/]]=] ] = { "..", long = [[\.\.]] },
    [ [=[(win\.ini|boot\.ini)]=] ] = { ".ini", long = [[\.ini]] },
    [ [=[(;|\||&&|\|\|)\s*(cat|ls|id|whoami|uname|pwd|wget|curl|nc|bash|sh|chmod|rm)\b]=] ] = commands,
    [ [=[`\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|rm)\b[^`]*`]=] ] = { "`", long = "`" },
    [OVERLONG] = { "%" },
}

-- 仅替换内置表达式的执行形式。纯空白注释完全属于原分隔符字符集，
-- 无需占用注释预算。含其他字符的注释必须在首个非分隔符之前的
-- 最后一个 /* 处开始，正文不含 * 或 /，结束位置也唯一，故可原子提交。
-- 保留原文、规则顺序、ID、例外和日志，编译失败时沿用原式。
local CALL_RULE = [=[\b(?:alert|confirm|prompt)[\s/*]*(?:/\*[^*/]{0,500}\*/[\s/*]*){0,64}\(]=]
local CALL_EXEC = [=[\b(?:alert|confirm|prompt)(?>[\s/*]*/\*(?=\s*+[^\s*/])[^*/]{1,500}+\*/){0,64}[\s/*]*+\(]=]

local MIN_SCAN = 256

-- 此条仅由非空 ASCII 字面量组成，每个分支至少三个字节。只认完整原文。
local UA = [[(HTTrack|Nikto|nmap|masscan|zmap|zgrab|dirbuster|gobuster|feroxbuster|dirsearch|wfuzz|ffuf|nuclei|httpx|whatweb|wafw00f|wpscan|joomscan|droopescan|acunetix|nessus|openvas|appscan|netsparker|w3af|arachni|commix|havij|pangolin|hydra|medusa|patator|xray|vulmap|afrog|libwww|PycURL|sqlmap|sqln|z-grab|grabber|harvest|paros|webinspect|zaproxy|zmeu|httperf|bench| SF/)]]

local native_compile
function _M.configure_native(path)
    native_compile = nil
    if not path or path == "" then return false end
    local ok, compile = pcall(function() return require("lib.native").open(path) end)
    if not ok then
        ngx.log(ngx.WARN, "INROWAF native scan unavailable; using Lua checks")
        return false
    end
    native_compile = compile
    return true
end

local function attach_native(filter, tokens)
    if native_compile then
        local ok, scan = pcall(native_compile, tokens)
        if ok then filter.native = scan end
    end
    return filter
end

-- 只有返回 0 才是明确排除。候选仍走原检查，异常时本 worker 停用此表。
local function excluded_native(filter, text)
    local ok, answer = pcall(filter.native, text)
    if ok and answer == 0 then return true end
    if not ok or answer ~= 1 then
        filter.native = nil
        ngx.log(ngx.WARN, "INROWAF native scan failed; using Lua checks")
    end
    return false
end

-- 短字段只扫一遍。每个必要片段保留至多四个连续字节；缩短只会
-- 增加回退 PCRE 的次数。用最后两字节索引，再向前核对一到两个字节。
local function short_filter(tokens, dense)
    local fold, suffix = {}, {}
    -- 仅初始化时构建的联合 UA 预筛使用连续数组，避免每个字节都查哈希表。
    if dense then
        for i = 1, 128 * 128 - 1 do suffix[i] = false end
    end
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
    return attach_native({ fold = fold, suffix = suffix }, tokens)
end

local function short_possible(filter, text)
    if filter.native and excluded_native(filter, text) then return false end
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

local function ua_tokens()
    local branches = {}
    for word in UA:gmatch("[^()|]+") do
        branches[#branches + 1] = word:gsub("[A-Z]", function(c)
            return string.char(c:byte() + 32)
        end)
    end
    return branches
end

-- 短 URL 的必要片段。每个分支都必须包含至少一个片段；
-- 只针对原文完全匹配的内置规则。NUL、非 ASCII 和未知规则走完整 PCRE。
local url_required = {
    [ [=[\.(svn|htaccess|bash_history|git|DS_Store)([?/]|$)]=] ] = { "." },
    [ [=[\.(bak|inc|old|mdb|sql|backup|java|class|swp|tar|gz|zip)([?/]|$)]=] ] = { "." },
    [ [=[(vhost|bbs|host|wwwroot|www|site|root|hytop|flashfxp).*\.rar]=] ] = { "." },
    [ [=[java\.lang]=] ] = { "." },
    [ [=[/(attachments|upimg|images|css|uploadfiles|html|uploads|templets|static|template|data|inc|forumdata|upload|includes|cache|avatar)/[\w.\-]+\.(php\d?|jspx?|jspf|phtml|phar)]=] ] = { "." },
    [ [=[/\.env(\.[\w.-]+)?([?/]|$)]=] ] = { "." },
    [ [=[/\.(aws|docker|npmrc|dockercfg|htpasswd)([?/]|$)]=] ] = { "." },
    [ [=[/(id_rsa|id_dsa|\.aws/credentials|\.docker/config\.json)([?/]|$)]=] ] = { ".", "/id_" },
    [ [=[/(actuator|druid|swagger-ui|v2/api-docs|v3/api-docs|server-status|server-info|jmx-console|web-console|invoker/(EJB|JMX))([?/]|$)]=] ] = { "/act", "/dru", "/swa", "/v2", "/v3", "/ser", "/jmx", "/web", "/inv" },
    [ [=[/(debug|waf-config|wafapi|nginx_status)([?/]|$)]=] ] = { "/deb", "/waf", "/ngi" },
    [ [=[/phpinfo\.php]=] ] = { "." },
    [ [=[(jndi:|class\.module\.classLoader)]=] ] = { ":", "." },
    [ OVERLONG ] = { "%" },
}

-- 原生层只处理 ASCII 必要片段。需要上下文的分号语句和比较规则
-- 保留原 PCRE。没有 select 时两条 SQL 分支同样可由各自的另一前提排除。
local function native_long(long, valid)
    local tokens = {}
    for _, rule in ipairs(valid) do
        local group = required[rule]
        if group.bucket == "sql" then
            group = {"from","limit","union"}
        elseif group.bucket == "comparison" then
            group = {}
        elseif group.statement then
            long.statement = rule
            group = {}
        elseif group.long == [[\(]] then
            group = {"("}
        elseif rule == OVERLONG then
            group = {"%c","%e0","%f0"}
        elseif group.long == [=[%0[ad]]=] then
            group = {"%0"}
        elseif group.long == [[\{\{|\{%|<%=]] then
            group = {"{{","{%","<%="}
        end
        for _, token in ipairs(group) do tokens[#tokens+1] = token end
    end
    attach_native(long, tokens)
end

local function build_filter(valid, namespace)
    if namespace == "url" then
        local tokens = {}
        for _, rule in ipairs(valid) do
            local group = url_required[rule]
            if not group then return nil end
            for _, token in ipairs(group) do tokens[#tokens + 1] = token end
        end
        return { short = short_filter(tokens) }
    end
    if namespace == "user-agent" and #valid == 1 and valid[1] == UA then
        return { short = short_filter(ua_tokens()) }
    end
    if namespace ~= "args" and namespace ~= "cookie" then
        return nil
    end
    local short = {}
    local buckets = { symbols = {}, words = {}, sql = {}, comparison = {} }
    for i = 1, #valid do
        local group = required[valid[i]]
        if not group then
            return nil
        end
        for _, token in ipairs(group) do
            short[#short + 1] = token
        end
        local pattern = group.long or valid[i]
        local parts = buckets[group.bucket or "symbols"]
        if not parts[pattern] then
            parts[#parts + 1] = pattern
            parts[pattern] = true
        end
    end
    -- 长字段使用与原规则相同的 PCRE 选项，避免转小写及逐个片段重复扫全文。
    -- 预筛不能编译时仍按原规则检测。
    local long = {}
    for name, parts in pairs(buckets) do
        if #parts > 0 then
            local pattern = table.concat(parts, "|")
            if not _M.validate(pattern) then return nil end
            long[name] = pattern
        end
    end
    if not _M.validate(ASCII_OR_OVERLONG) or (long.sql and not _M.validate("select")) then return nil end
    if native_compile and #valid >= 16 then native_long(long,valid) end
    return { long = long, short = #valid >= 16 and short_filter(short) or nil }
end

-- 只合并两个已核对规则组的必要片段，不合并规则或 ID。即使精简了参数
-- 规则组，也要让百分号回到原流程，以便检查每一轮解码后的 UA。
function _M.ua_filter(ua, args)
    if ua.total ~= 1 or ua.list[1] ~= UA
        or not (ua.filter and ua.filter.short and args.filter and args.filter.short)
        or #ua.rejected > 0 or #args.rejected > 0 then
        return nil
    end
    local tokens = ua_tokens()
    tokens[#tokens + 1] = "%"
    for _, rule in ipairs(args.list) do
        for _, token in ipairs(required[rule]) do
            tokens[#tokens + 1] = token
        end
    end
    return short_filter(tokens, true)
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

function _M.ua_possible(filter, subject)
    if #subject >= MIN_SCAN then return true end
    local ok, maybe = pcall(short_possible, filter, subject)
    if not ok then
        record_runtime_error("user-agent prefilter", maybe)
        return true
    end
    return maybe
end

local function signal(pattern, subject)
    local ok, from, to, err = pcall(ngx.re.find, subject, pattern, FLAGS)
    err = err or (from == nil and type(to) == "string" and to or nil)
    if not ok or err then
        record_runtime_error(pattern, err or from)
        return nil
    end
    return from ~= nil
end

local function possible(filter, subject)
    if filter.native and excluded_native(filter, subject) then
        if filter.statement and string.find(subject, ";", 1, true)
            and signal(filter.statement, subject) ~= false then return true end
        if filter.comparison and string.find(subject, "=", 1, true)
            and signal(filter.comparison, subject) ~= false then return true end
        return false
    end
    -- 只有确认未命中（false）才可排除。nil 表示执行失败，必须回到完整规则。
    if subject:byte() >= 128 then
        local found = signal(ASCII_OR_OVERLONG, subject)
        if found ~= true then return found == nil end
    end
    if string.find(subject, "\0", 1, true) then return true end
    if filter.symbols and signal(filter.symbols, subject) ~= false then return true end
    if filter.words and signal(filter.words, subject) ~= false then return true end
    if filter.sql then
        local found = signal("select", subject)
        if found == nil or (found and signal(filter.sql, subject) ~= false) then return true end
    end
    if filter.comparison and string.find(subject, "=", 1, true) then
        return signal(filter.comparison, subject) ~= false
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

    local exec = {}
    local joined = nil
    if #valid > 0 then
        local parts = {}
        for i = 1, #valid do
            local pattern = valid[i]
            if pattern == CALL_RULE and _M.validate(CALL_EXEC) then
                pattern = CALL_EXEC
            end
            exec[i] = pattern
            parts[i] = "(?:" .. pattern .. ")"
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
        exec = exec,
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
            elseif #subject >= MIN_SCAN and filter.long and not possible(filter.long, subject) then
                -- 仅长字段必要条件全部排除才返回第四项。合并正则未命中、
                -- 规则例外、预筛出错都不能证明 JSON 内部的原样字符串无候选。
                return false, nil, nil, #obj.rejected == 0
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
        local rok, from, _, rerr = pcall(ngx.re.find, subject, (obj.exec or list)[i], FLAGS)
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
