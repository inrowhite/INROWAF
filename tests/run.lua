-- tests/run.lua
-- 纯逻辑单元测试。用 fengari（JS 实现的 Lua 5.3 虚拟机）运行，
-- 缺少的部分（ngx、共享字典、正则引擎）用等价的桩替代。
--
-- 运行：node tests/run.js
-- 注意：Lua 5.3 与目标环境 LuaJIT(5.1) 的差异由 run.js 里的禁用语法扫描兜住。

package.path = "waf/?.lua;" .. package.path

local failures = 0
local checks = 0

local function ok(cond, name, detail)
    checks = checks + 1
    if not cond then
        failures = failures + 1
        print("  FAIL  " .. name .. (detail and ("  -- " .. tostring(detail)) or ""))
    end
end

local function eq(actual, expected, name)
    ok(actual == expected, name,
       "expected=" .. tostring(expected) .. " actual=" .. tostring(actual))
end

------------------------------------------------------------------------
-- ngx 桩
------------------------------------------------------------------------

local clock = 1000

local function new_dict()
    local d = { store = {}, exp = {} }

    function d:get(k)
        local e = d.exp[k]
        if e and e < clock then
            d.store[k] = nil
            d.exp[k] = nil
            return nil
        end
        return d.store[k]
    end

    function d:set(k, v, ttl)
        d.store[k] = v
        if ttl and ttl > 0 then
            d.exp[k] = clock + ttl
        else
            d.exp[k] = nil
        end
        return true
    end

    function d:incr(k, n, init, ttl)
        local cur = d:get(k)
        if cur == nil then
            if init == nil then
                return nil, "not found"
            end
            d:set(k, init, ttl)
            cur = init
        end
        d.store[k] = cur + n
        return cur + n
    end

    function d:delete(k)
        d.store[k] = nil
        d.exp[k] = nil
    end

    function d:get_keys()
        local keys = {}
        for k in pairs(d.store) do
            if d:get(k) ~= nil then
                keys[#keys + 1] = k
            end
        end
        return keys
    end

    function d:ttl(k)
        local e = d:get(k) and d.exp[k]
        return e and (e - clock) or 0
    end

    function d:flush_expired()
        return 0
    end

    return d
end

local shared = {
    urllimit = new_dict(),
    iplimit = new_dict(),
    localipblacklist = new_dict(),
    rdbipblacklist = new_dict(),
    waf_pending = new_dict(),
    waf_stats = new_dict(),
}

ngx = {
    now = function() return clock end,
    time = function() return math.floor(clock) end,
    log = function() end,
    ctx = {},
    var = {},
    header = {},
    status = 0,
    INFO = 7, ERR = 4, DEBUG = 8,
    exit = function() error("ngx.exit called", 0) end,
    print = function() end,
    say = function() end,
    shared = shared,
    timer = { at = function() return true end },
    worker = { id = function() return 0 end, pid = function() return 1 end, count = function() return 2 end },
    req = {
        get_method = function() return "GET" end,
        read_body = function() ngx.__body_read = true end,
        get_body_data = function() return ngx.__body end,
    },
    unescape_uri = function(s) return (s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end)) end,
    crc32_long = function(s)
        local h = 0
        for i = 1, #s do h = (h * 31 + s:byte(i)) % 2147483647 end
        return h
    end,
}

-- ngx.re.find 的近似实现：用 Lua 模式代替 PCRE。
-- 只用于验证"合并正则 + 归因"的流程逻辑，不能替代真实 PCRE 测试。
-- 合并后的模式形如 (?:r1)|(?:r2)，这里按 | 拆开逐个尝试，模拟 alternation。
local function split_plain(s, delim)
    local out = {}
    local start = 1
    while true do
        local a, b = s:find(delim, start, true)
        if not a then
            out[#out + 1] = s:sub(start)
            return out
        end
        out[#out + 1] = s:sub(start, a - 1)
        start = b + 1
    end
end

local function strip_group(p)
    p = p:gsub("^%(%?:", "")
    if p:sub(-1) == ")" then
        p = p:sub(1, -2)
    end
    return p
end

ngx.re = {
    find = function(subject, pattern, opts)
        if type(subject) ~= "string" or type(pattern) ~= "string" or pattern == "" then
            return nil
        end

        if pattern:find(")|(?:", 1, true) then
            local body = strip_group(pattern)
            for _, alt in ipairs(split_plain(body, ")|(?:")) do
                local a, b = string.find(subject, strip_group(alt))
                if a then
                    return a, b
                end
            end
            return nil
        end

        local okk, a, b = pcall(string.find, subject, strip_group(pattern))
        if okk and a then
            return a, b
        end
        return nil
    end,
}

------------------------------------------------------------------------
-- 1. util
------------------------------------------------------------------------

local util = require "lib.util"

local parts = util.split("a,b,,c", ",")
eq(#parts, 4, "util.split 保留空段")
eq(parts[1], "a", "util.split 第 1 段")
eq(parts[3], "", "util.split 中间空段")
eq(util.split("a.b.c", ".")[3], "c", "util.split 点分隔")

eq(util.trim("  x \r\n"), "x", "util.trim 去空白与 CR")
eq(util.trim(nil), nil, "util.trim nil 安全")

local c1, s1 = util.parse_rate("100/60", 1, 1)
eq(c1, 100, "parse_rate 次数")
eq(s1, 60, "parse_rate 秒数")
local c2, s2 = util.parse_rate("bad", 9, 8)
eq(c2, 9, "parse_rate 非法回退次数")
eq(s2, 8, "parse_rate 非法回退秒数")

local set = util.set({ "php", "jsp" })
ok(set.php and set.jsp and not set.asp, "util.set")

-- 多重 URL 解码：%252e -> %2e -> .
local chain = util.decode_chain("%252e%252e%252f", 3)
eq(#chain, 2, "decode_chain 解两轮")
eq(chain[2], "../", "decode_chain 最终变体")

eq(#util.decode_chain("abc", 3), 0, "decode_chain 无编码返回空")
eq(#util.decode_chain("%25252527", 8), 4, "decode_chain 逐层解码到无百分号")
eq(#util.decode_chain(nil, 3), 0, "decode_chain nil 安全")

-- IIS / ASP.NET 风格 %uXXXX：只解 %XX 的 WAF 会被绕过
local u1 = util.decode_chain("%u0075%u006e%u0069%u006f%u006e%20select%201", 8)
ok(#u1 >= 1 and u1[1] == "union select 1", "%uXXXX 解码成 ASCII")
local u2 = util.decode_chain("%u002e%u002e%u002fetc%u002fpasswd", 8)
ok(#u2 >= 1 and u2[1] == "../etc/passwd", "%uXXXX 解码出路径穿越")
local u3 = util.decode_chain("%U0041%u0042", 8)
ok(#u3 >= 1 and u3[1] == "AB", "%uXXXX 大小写混合与全大写")
eq(#util.decode_chain("%u00zz", 8), 0, "%u 后非十六进制原样保留")
eq(util.decode_chain("%u4e2d", 8)[1], "中", "%u 中文码点解码为 UTF-8")

eq(util.sanitize_log("a\tb\nc", 20), "a\\x09b\\x0ac", "sanitize_log 转义 Tab/换行")
eq(util.sanitize_log(nil, 20), "-", "sanitize_log nil")
eq(util.sanitize_log("abcdef", 3), "abc...", "sanitize_log 截断")

local form_chain = util.form_decode_chain("id=1+or+1=1", 8)
eq(form_chain[1], "id=1 or 1=1", "表单解码把 + 转为空格")
local literal_plus = util.form_decode_chain("a%2Bb+c", 8)
eq(literal_plus[1], "a%2Bb c", "表单解码先处理字面 +")
eq(literal_plus[2], "a+b c", "表单百分号解码保留 %2B 为 +")
eq(#util.form_decode_chain("plain", 8), 0, "无表单编码时不增加变体")
ok(util.needs_decode("a%20b"), "单个百分号编码需要解码")
eq(util.form_decode_chain("a%20b", 8)[1], "a b", "无加号时仍解码百分号")
eq(util.needs_decode(("a"):rep(4096)), false, "纯文本不生成变体")
do
    local lock = os.getenv("WAF_TEST_LOCK") or "test.lock"
    local result, reason = util.with_file_lock(lock, function() return nil, "write failed" end)
    ok(not result and reason == "write failed", "锁内写入失败不得报告成功")
end

------------------------------------------------------------------------
-- 2. ip
------------------------------------------------------------------------

local ipmod = require "lib.ip"

eq(ipmod.v4_to_int("0.0.0.0"), 0, "v4 全零")
eq(ipmod.v4_to_int("1.1.1.1"), 16843009, "v4 1.1.1.1")
eq(ipmod.v4_to_int("255.255.255.255"), 4294967295, "v4 全一")
eq(ipmod.v4_to_int("256.1.1.1"), nil, "v4 越界拒绝")
eq(ipmod.v4_to_int("1.2.3"), nil, "v4 段数不足拒绝")
eq(ipmod.v4_to_int("0001.1.1.1"), nil, "v4 超长段拒绝")
eq(ipmod.v4_to_int("unknown"), nil, "v4 非 IP 拒绝")
eq(ipmod.v4_to_int(nil), nil, "v4 nil 安全")

eq(ipmod.int_to_v4(16843009), "1.1.1.1", "int_to_v4 往返")

local e = ipmod.parse_entry("10.0.0.5")
ok(e and e.kind == "ip" and e.value == ipmod.v4_to_int("10.0.0.5"), "parse 单 IP")

e = ipmod.parse_entry("10.0.0.20-10.0.0.10")
ok(e and e.kind == "range" and e.lo < e.hi, "parse 区间自动校正顺序")

e = ipmod.parse_entry("192.168.1.0/24")
ok(e and e.kind == "cidr" and e.bits == 24 and e.net == ipmod.v4_to_int("192.168.1.0"), "parse CIDR")

e = ipmod.parse_entry("1.1.1.1_10000000000000000")
ok(e and e.kind == "ip", "parse 带过期时间戳后缀")

eq(ipmod.parse_entry("nonsense"), nil, "parse 非法条目")
eq(ipmod.parse_entry("10.0.0.0/33"), nil, "parse 掩码越界拒绝")

local m = ipmod.build({
    "1.1.1.1",
    "10.0.0.4",
    "10.0.0.10-10.0.0.20",
    "192.168.1.0/24",
    "172.16.0.0/12",
    "8.8.8.8/32",
})

ok(ipmod.matcher_match(m, "1.1.1.1"), "match 精确")
ok(not ipmod.matcher_match(m, "1.1.1.2"), "match 精确未命中")
ok(ipmod.matcher_match(m, "10.0.0.4"), "match 区间外精确")
ok(ipmod.matcher_match(m, "10.0.0.10"), "match 区间下边界")
ok(ipmod.matcher_match(m, "10.0.0.20"), "match 区间上边界")
ok(not ipmod.matcher_match(m, "10.0.0.21"), "match 区间上界外")
ok(not ipmod.matcher_match(m, "10.0.0.9"), "match 区间下界外")
ok(ipmod.matcher_match(m, "192.168.1.77"), "match /24")
ok(not ipmod.matcher_match(m, "192.168.2.1"), "match /24 外")
ok(ipmod.matcher_match(m, "172.31.255.255"), "match /12 上界")
ok(not ipmod.matcher_match(m, "172.32.0.1"), "match /12 外")
ok(ipmod.matcher_match(m, "8.8.8.8"), "match /32 落入精确桶")

local overlapping = ipmod.build({
    "10.0.0.0-10.0.0.255",
    "10.0.0.100-10.0.0.110",
})
ok(ipmod.matcher_match(overlapping, "10.0.0.105"), "重叠区间内层命中")
ok(ipmod.matcher_match(overlapping, "10.0.0.150"), "重叠区间外层不能漏判")
ok(not ipmod.matcher_match(overlapping, "10.0.1.1"), "重叠区间外不命中")

local empty = ipmod.build({})
ok(not ipmod.matcher_match(empty, "1.1.1.1"), "空匹配器不命中")
eq(empty.count, 0, "空匹配器计数")

-- 传入已解析的整数，应跳过重复解析
ok(ipmod.matcher_match(m, nil, ipmod.v4_to_int("1.1.1.1")), "match 复用整数参数")

-- IPv6
eq(#ipmod.v6_to_bytes("2001:db8::1"), 16, "v6 解析 16 字节")
eq(#ipmod.v6_to_bytes("::1"), 16, "v6 全零压缩")
eq(#ipmod.v6_to_bytes("::ffff:10.0.0.1"), 16, "v6 IPv4 映射")
eq(ipmod.v6_to_bytes("2001:db8:::1"), nil, "v6 非法双冒号拒绝")
eq(ipmod.v6_to_bytes("1:2:3:4:5:6:7:8:9"), nil, "v6 段数过多拒绝")
eq(ipmod.v6_to_bytes("gggg::1"), nil, "v6 非法字符拒绝")
ok(ipmod.is_ip("::1"), "is_ip v6")
ok(ipmod.is_ip("1.2.3.4"), "is_ip v4")
ok(not ipmod.is_ip("1.2.3"), "is_ip 非法")

local e6 = ipmod.parse_entry("2001:db8::1")
ok(e6 and e6.kind == "ip6", "parse 单个 v6")

e6 = ipmod.parse_entry("2001:db8::/32")
ok(e6 and e6.kind == "cidr6" and e6.bits == 32, "parse v6 CIDR")

e6 = ipmod.parse_entry("2001:db8::1/128")
ok(e6 and e6.kind == "ip6", "parse v6 /128 归一到精确")

e6 = ipmod.parse_entry("::ffff:10.0.0.1")
ok(e6 and e6.kind == "ip" and e6.value == ipmod.v4_to_int("10.0.0.1"),
   "parse IPv4 映射地址归一到 v4")

local m6 = ipmod.build({
    "2001:db8::1",
    "2001:db8:1::/48",
    "::1",
})
ok(ipmod.matcher_match(m6, "2001:db8::1"), "v6 精确命中")
ok(not ipmod.matcher_match(m6, "2001:db8::2"), "v6 精确未命中")
ok(ipmod.matcher_match(m6, "2001:db8:1:2::5"), "v6 /48 命中")
ok(not ipmod.matcher_match(m6, "2001:db8:2::5"), "v6 /48 外")
ok(ipmod.matcher_match(m6, "::1"), "v6 回环命中")
ok(not ipmod.matcher_match(m6, "1.1.1.1"), "v6 匹配器不误伤 v4")

------------------------------------------------------------------------
-- 3. rules
------------------------------------------------------------------------

local rules = require "lib.rules"

-- 这些规则必须是既符合 Lua 模式、又能表达测试意图的写法（桩只用 Lua 模式）
local obj = rules.compile({ "select.+", "%.%.", "abc" })
eq(obj.total, 3, "rules 全部编译")
ok(obj.joined ~= nil, "rules 合并正则已生成")

-- joined 编译失败时（joined=nil）必须退化为逐条匹配，不能静默停用该字段
local fallback = { list = { "abc" }, total = 1, joined = nil }
local fbh, fbr = rules.match(fallback, "xxabcxx")
ok(fbh and fbr == "abc", "rules joined 缺失时逐条兜底")
ok(not rules.match(fallback, "zzz"), "rules 兜底未命中")

local hit, rule = rules.match(obj, "id=1 select * from users")
ok(hit, "rules 命中合并正则")
eq(rule, "select.+", "rules 归因到具体规则")
local _, _, select_id = rules.match(obj, "id=1 select * from users")
ok(select_id and select_id:match("^%x+$") and #select_id == 16, "rules 命中返回 16 位稳定 ID")
local obj_same = rules.compile({ "select.+", "%.%.", "abc" })
local obj_other = rules.compile({ "select.+", "%.%.", "abc" }, "args")
eq(obj_same.ids[1], select_id, "rules ID 不随编译次数变化")
ok(obj_other.ids[1] ~= select_id, "rules ID 包含字段命名空间")

local allowed_attack = function(_, id) return id == obj.ids[3] end
hit = rules.match(obj, "abc", allowed_attack)
ok(not hit, "rules 单条命中被例外后放行")
hit, rule = rules.match(obj, "abc select 1", allowed_attack)
ok(hit and rule == "select.+", "rules 例外后继续检查其他命中规则")

hit = rules.match(obj, "hello world")
ok(not hit, "rules 正常流量不命中")

hit = rules.match(rules.compile({}), "anything")
ok(not hit, "rules 空规则集不命中")

hit = rules.match(obj, "")
ok(not hit, "rules 空字符串不命中")

local original_find = ngx.re.find
ngx.re.find = function(subject, pattern, opts)
    if pattern == "(?:attack)" then
        return nil, nil, "pcre_exec failed: match limit"
    end
    return original_find(subject, pattern, opts)
end
local runtime_obj = { list = { "attack" }, total = 1, joined = "(?:attack)" }
hit, rule = rules.match(runtime_obj, "xx attack xx")
ok(hit and rule == "attack", "合并正则运行错误时逐条检测兜底")
ok(rules.stats().runtime_errors >= 1, "正则运行错误计入监控")
ngx.re.find = original_find

local optional_stats_dict = shared.waf_stats
shared.waf_stats = nil
shared.waf_pending:set("regex:errors", 42, 0)
eq(rules.stats().runtime_errors, 42, "缺少 waf_stats 时使用 waf_pending 聚合错误")
shared.waf_stats = optional_stats_dict
shared.waf_pending:delete("regex:errors")

local policy = require "lib.policy"
local policy_obj = policy.compile({
    select_id .. "|args|/api/search",
    select_id .. "|post-body|/api/*",
    "0123456789abcdef|*|*",
})
eq(policy_obj.total, 3, "policy 编译有效例外")
ok(policy.allows(policy_obj, select_id, "args", "/api/search"), "policy 精确路径命中")
ok(not policy.allows(policy_obj, select_id, "args", "/api/search/"), "policy 精确路径不扩大范围")
ok(policy.allows(policy_obj, select_id, "post-body", "/api/search/"), "policy 前缀路径命中")
ok(not policy.allows(policy_obj, select_id, "cookie", "/api/search"), "policy 字段隔离")
ok(policy.allows(policy_obj, "0123456789abcdef", "url", "/anything"), "policy 全字段全路径")
ok(not policy.allows(policy_obj, nil, "args", "/api/search"), "policy 无规则 ID 不放行")
ok(not policy.parse_line("bad|args|/"), "policy 非法 ID 拒绝")
ok(not policy.parse_line(select_id .. "|unknown|/"), "policy 非法字段拒绝")
ok(not policy.parse_line(select_id .. "|args|relative"), "policy 相对路径拒绝")

------------------------------------------------------------------------
-- 4. body（文件名后缀 + multipart）
------------------------------------------------------------------------

local bodymod = require "lib.body"

bodymod.init({
    post_max_size = 262144,
    body_scan_prefix = 4096,
    multipart_max_parts = 16,
    black_fileExt = { "php", "jsp", "hta" },
}, obj, rules)

local exts = bodymod.filename_exts("shell.php.jpg")
eq(#exts, 2, "exts 双重后缀拆出 2 段")
eq(exts[1], "jpg", "exts 最后一段优先")
eq(exts[2], "php", "exts 上一段保留")

eq(#bodymod.filename_exts("noext"), 0, "exts 无点号不算后缀")

ok(bodymod.ext_blocked("a.PHP"), "ext 大写也能命中")
ok(bodymod.ext_blocked("a.php.jpg"), "ext 双重后缀命中")
ok(not bodymod.ext_blocked("a.jpg"), "ext 正常图片放行")
ok(bodymod.ext_blocked("a.jspx") == nil, "ext 未列入的后缀放行")

-- 构造一个 multipart 请求
local boundary = "----wafboundary"
local mp = ""
    .. "--" .. boundary .. "\r\n"
    .. 'Content-Disposition: form-data; name="note"\r\n\r\n'
    .. "hello world\r\n"
    .. "--" .. boundary .. "\r\n"
    .. 'Content-Disposition: form-data; name="upload"; filename="shell.php"\r\n'
    .. "Content-Type: application/x-php\r\n\r\n"
    .. "<?php system($_GET[1]); ?>\r\n"
    .. "--" .. boundary .. "--\r\n"

ngx.var = {
    waf_skip_body = "0",
    http_content_type = "multipart/form-data; boundary=" .. boundary,
    http_content_length = tostring(#mp),
}
ngx.req.get_method = function() return "POST" end
ngx.req.get_body_data = function() return mp end

local bhit, brule, bkind = bodymod.check()
ok(bhit, "multipart 检出恶意文件后缀")
eq(bkind, "upload-ext", "multipart 命中类型为 upload-ext")

-- 合法上传 + 正常字段，不应命中
local benign = ""
    .. "--" .. boundary .. "\r\n"
    .. 'Content-Disposition: form-data; name="note"\r\n\r\n'
    .. "normal note\r\n"
    .. "--" .. boundary .. "\r\n"
    .. 'Content-Disposition: form-data; name="upload"; filename="photo.png"\r\n'
    .. "Content-Type: image/png\r\n\r\n"
    .. "\137PNG\r\n"
    .. "--" .. boundary .. "--\r\n"

ngx.var.http_content_type = "multipart/form-data; boundary=" .. boundary
ngx.var.http_content_length = tostring(#benign)
ngx.req.get_body_data = function() return benign end

bhit = bodymod.check()
ok(not bhit, "multipart 正常上传放行")

local function check_raw_multipart(content)
    ngx.var.waf_skip_body = "0"
    ngx.var.http_content_type = "multipart/form-data; boundary=" .. boundary
    ngx.var.http_content_length = tostring(#content)
    ngx.req.get_body_data = function() return content end
    return bodymod.check()
end

local lf_ok = "--" .. boundary .. "\n"
    .. 'Content-Disposition: form-data; name="note"\n\n'
    .. "normal note\n"
    .. "--" .. boundary .. "--\n"
bhit = check_raw_multipart(lf_ok)
ok(not bhit, "multipart LF-only 正常请求放行")

local lf_attack = "--" .. boundary .. "\n"
    .. 'Content-Disposition: form-data; name="note"\n\n'
    .. "1 union select 1,2\n"
    .. "--" .. boundary .. "--\n"
bhit = check_raw_multipart(lf_attack)
ok(bhit, "multipart LF-only 攻击仍被检测")

local padded = "--" .. boundary .. " \t\r\n"
    .. 'Content-Disposition: form-data; name="note"\r\n\r\n'
    .. "normal note\r\n"
    .. "--" .. boundary .. "-- \t\r\n"
bhit = check_raw_multipart(padded)
ok(not bhit, "multipart 定界符空格 Tab 填充兼容")

local function check_multipart_fields(values)
    local chunks = {}
    for i = 1, #values do
        chunks[#chunks + 1] = "--" .. boundary .. "\r\n"
            .. 'Content-Disposition: form-data; name="f' .. i .. '"\r\n\r\n'
            .. values[i] .. "\r\n"
    end
    chunks[#chunks + 1] = "--" .. boundary .. "--\r\n"
    local content = table.concat(chunks)
    ngx.var.waf_skip_body = "0"
    ngx.var.http_content_type = "multipart/form-data; boundary=" .. boundary
    ngx.var.http_content_length = tostring(#content)
    ngx.req.get_body_data = function() return content end
    return bodymod.check()
end

bhit = check_multipart_fields({ string.rep("a", 5000) .. " select 1" })
ok(bhit, "multipart 文本字段不截断，4096 字节后的攻击可检出")

bhit = check_multipart_fields({ "%2573elect%25201" })
ok(bhit, "multipart 文本字段执行多重 URL 解码")

local normal_parts = {}
for i = 1, 16 do normal_parts[i] = "normal" end
bhit = check_multipart_fields(normal_parts)
ok(not bhit, "multipart 恰好达到 part 上限仍放行")
normal_parts[17] = "select 1"
bhit, brule, bkind = check_multipart_fields(normal_parts)
ok(bhit, "multipart 超过 part 上限明确拦截")
eq(bkind, "post-body", "multipart 超限归类为正文检测")

-- 表单正文里的注入（桩正则用 Lua 模式，所以这里用 select.+）
local form = "q=1+union+select+1,2"
ngx.var.http_content_type = "application/x-www-form-urlencoded"
ngx.var.http_content_length = tostring(#form)
ngx.req.get_body_data = function() return form end

bhit, brule = bodymod.check()
ok(bhit, "urlencoded 正文检出注入")

local too_many_fields = string.rep("a=1&", 512) .. "a=1"
ngx.var.http_content_length = tostring(#too_many_fields)
ngx.req.get_body_data = function() return too_many_fields end
bhit = bodymod.check()
ok(bhit, "urlencoded 超过 form_max_fields 明确拦截")

-- 跳过标记生效
ngx.var.waf_skip_body = "1"
ngx.req.get_body_data = function() return form end
bhit = bodymod.check()
ok(not bhit, "waf_skip_body=1 时跳过正文检测")
ngx.var.waf_skip_body = "0"

-- 超过 post_max_size 明确拦截
ngx.var.http_content_length = tostring(999999999)
bhit = bodymod.check()
ok(bhit, "超限正文拦截而非跳过检测")

-- 媒体类型大小写不敏感：Application/Json 必须进入正文检测
local json_inj = '{"q":"1 union select 1,2"}'
ngx.var.waf_skip_body = "0"
ngx.var.http_content_type = "Application/Json"
ngx.var.http_content_length = tostring(#json_inj)
ngx.req.get_body_data = function() return json_inj end
bhit = bodymod.check()
ok(bhit, "Content-Type 大小写不敏感，Application/Json 仍检测正文")

ngx.var.http_content_type = "application/problem+json"
bhit = bodymod.check()
ok(bhit, "application/*+json 仍检测正文")

local json_escaped = '{"outer":[{"q":"\\u0073elect * from users"}]}'
ngx.var.http_content_type = "application/json"
ngx.var.http_content_length = tostring(#json_escaped)
ngx.req.get_body_data = function() return json_escaped end
bhit = bodymod.check()
ok(bhit, "JSON 字符串 unicode 转义解码后检出注入")

local json_key_escaped = '{"\\u0073elect * from users":"safe"}'
ngx.var.http_content_length = tostring(#json_key_escaped)
ngx.req.get_body_data = function() return json_key_escaped end
bhit = bodymod.check()
ok(bhit, "JSON 对象键也执行解码检测")

local json_nested_ok = '{"outer":[{"q":"ordinary text","n":1}],"ok":true}'
ngx.var.http_content_length = tostring(#json_nested_ok)
ngx.req.get_body_data = function() return json_nested_ok end
bhit = bodymod.check()
ok(not bhit, "JSON 嵌套正常业务字段放行")

local json_deep = string.rep("[", 33) .. "1" .. string.rep("]", 33)
ngx.var.http_content_length = tostring(#json_deep)
ngx.req.get_body_data = function() return json_deep end
bhit = bodymod.check()
ok(bhit, "JSON 超深嵌套明确拦截")

local json_many = "[" .. string.rep("1,", 1024) .. "1]"
ngx.var.http_content_length = tostring(#json_many)
ngx.req.get_body_data = function() return json_many end
bhit = bodymod.check()
ok(bhit, "JSON 节点数超限明确拦截")

ngx.var.http_content_type = "text/plain"
ngx.var.http_content_length = tostring(#json_inj)
ngx.req.get_body_data = function() return json_inj end
bhit = bodymod.check()
ok(bhit, "text/plain 不再绕过通用正文检测")

local binary_payload = "\0\1\2" .. json_inj
ngx.var.http_content_type = "application/octet-stream"
ngx.var.http_content_length = tostring(#binary_payload)
ngx.req.get_body_data = function() return binary_payload end
bhit = bodymod.check()
ok(not bhit, "明显二进制正文不进入文本规则避免误伤")

ngx.var.http_content_type = "application/octet-stream"
ngx.var.http_content_length = tostring(#json_inj)
ngx.req.get_body_data = function() return json_inj end
bhit = bodymod.check()
ok(bhit, "octet-stream 伪装的文本攻击仍被检测")

-- 缺失 Content-Type 不能变成"整段不检"：攻击者故意不发这个头
ngx.var.http_content_type = nil
ngx.var.http_content_length = tostring(#json_inj)
ngx.req.get_body_data = function() return json_inj end
bhit = bodymod.check()
ok(bhit, "缺失 Content-Type 时仍检测正文")

-- boundary 参数名大小写不敏感
ngx.var.http_content_type = "multipart/form-data; BOUNDARY=" .. boundary
ngx.var.http_content_length = tostring(#mp)
ngx.req.get_body_data = function() return mp end
bhit, brule, bkind = bodymod.check()
ok(bhit and bkind == "upload-ext", "boundary 参数名大小写不敏感仍能解析 multipart")

ngx.var.http_content_type = "multipart/form-data"
bhit, brule, bkind = bodymod.check()
ok(bhit and bkind == "post-body", "multipart 缺失 boundary 明确拦截")

ngx.var.http_content_type = "multipart/form-data; boundary=" .. boundary
ngx.req.get_body_data = function() return "--" .. boundary .. "\r\nbroken" end
bhit = bodymod.check()
ok(bhit, "multipart 无法解析时明确拦截")

-- chunked 正文取不到（无 Content-Length、有 Transfer-Encoding）必须拦截
ngx.var.http_content_type = "application/json"
ngx.var.http_content_length = nil
ngx.var.http_transfer_encoding = "chunked"
ngx.req.get_body_data = function() return nil end
bhit = bodymod.check()
ok(bhit, "chunked 大正文取不到时 fail-closed")

-- 既无 Content-Length 也无 Transfer-Encoding：视为本就无正文，放行
ngx.var.http_transfer_encoding = nil
ngx.req.get_body_data = function() return nil end
bhit = bodymod.check()
ok(not bhit, "无正文且未声明长度时放行")

ngx.req.get_method = function() return "GET" end
ngx.var.http_content_type = "text/plain"
ngx.var.http_content_length = tostring(#json_inj)
ngx.req.get_body_data = function() return json_inj end
bhit = bodymod.check()
ok(bhit, "GET 正文不再因方法门禁跳过检测")

ngx.var.http_content_type = nil
ngx.var.http_content_length = nil
ngx.var.http_transfer_encoding = nil
ngx.req.get_body_data = function() return nil end
bhit = bodymod.check()
ok(not bhit, "GET 无正文时自然放行")

------------------------------------------------------------------------
-- 5. blacklist
------------------------------------------------------------------------

local blacklist = require "lib.blacklist"

-- fengari 没实现 io.open，这里把文件读取换成桩（本组测试只验证字典逻辑）
util.read_lines = function() return {} end
util.read_file = function() return nil, "stub" end

blacklist.init({
    rulepath = "waf/wafconf/",
    black_count = 3,
    black_window = 60,
    ip_black_time = 20,
    check_black_time = 10,
    redis_host = "",
    redis_port = 6379,
    redis_timeout = 100,
    redis_key = "ipblacklist",
    redis_ttl = 5,
})

-- 前 3 次不封禁，第 4 次触发
eq(blacklist.register_attack("9.9.9.9"), false, "攻击计数 1 不封禁")
eq(blacklist.register_attack("9.9.9.9"), false, "攻击计数 2 不封禁")
eq(blacklist.register_attack("9.9.9.9"), false, "攻击计数 3 不封禁")
eq(blacklist.register_attack("9.9.9.9"), true, "攻击计数 4 触发封禁")

local blocked, source = blacklist.lookup("9.9.9.9")
ok(blocked, "封禁后 lookup 命中")
eq(source, "local", "命中来源为 local")

ok(not blacklist.lookup("9.9.9.8"), "未封禁 IP 不命中")

-- 手工封禁立即生效
blacklist.ban("7.7.7.7", 60)
ok(blacklist.lookup("7.7.7.7"), "手工 ban 立即生效")

-- 已封禁的 IP 不再重复计数
eq(blacklist.register_attack("9.9.9.9"), false, "已封禁不再重复封禁")

-- 过期后自动解封（推进时钟越过 ip_black_time）
clock = clock + 100
ok(not blacklist.lookup("9.9.9.9"), "封禁到期后放行")

shared.rdbipblacklist:set("8.8.8.8", 1, 60)
do
    local hit, source = blacklist.lookup("8.8.8.8")
    ok(hit and source == "redis", "Redis 精确 IP 立即参与判定，不依赖统计采样")
end

blacklist.ban("6.6.6.6", 60)
blacklist.cancel_pending("6.6.6.6")
local pending_found = false
for _, key in ipairs(shared.waf_pending:get_keys()) do
    local value = shared.waf_pending:get(key)
    if type(value) == "string" and value:match("^6%.6%.6%.6|") then
        pending_found = true
    end
end
ok(not pending_found, "解封清理待落盘封禁队列")

------------------------------------------------------------------------
-- 6. blacklist 封禁时长升级
------------------------------------------------------------------------

local blacklist = require "lib.blacklist"
eq(blacklist.escalated_ttl(20, 1), 20, "ban ttl 第 1 次")
eq(blacklist.escalated_ttl(20, 2), 40, "ban ttl 第 2 次翻倍")
eq(blacklist.escalated_ttl(20, 3), 80, "ban ttl 第 3 次")
eq(blacklist.escalated_ttl(20, 0), 20, "ban ttl 非法次数按 1 次")
eq(blacklist.escalated_ttl(20, 99), 3600, "ban ttl 上限 1 小时")

------------------------------------------------------------------------
-- 7. stats / 跨 worker 日志统计
------------------------------------------------------------------------

local statsmod = require "lib.stats"
ok(statsmod.init({}), "统计字典初始化")
statsmod.hit()
statsmod.block("urlCCDeny")
local stat_series = statsmod.series(1)
eq(stat_series[1].total, 1, "请求计数")
eq(stat_series[1].blocked, 1, "拦截计数")
ok(statsmod.since() ~= nil, "统计起点存在")

shared.waf_stats:set("log:dropped", 7, 0)
shared.waf_stats:set("log:buffered:slot:0", 2, 30)
shared.waf_stats:set("log:buffered:slot:1", 3, 30)
local logstats = require("lib.log").stats()
eq(logstats.dropped, 7, "日志丢弃聚合所有 worker")
eq(logstats.buffered, 5, "日志缓冲聚合所有 worker")

local failure = require "lib.failure"
failure.init("open")
local failure_before = failure.stats().total
failure.handle("exec", "unit-open")
eq(failure.stats().total, failure_before + 1, "failure 内部故障计数")
eq(failure.stats().fail_open >= 1, true, "failure 默认 fail-open")
ngx.var.waf_failure_mode = "closed"
local closed_ok = pcall(failure.handle, "exec", "unit-closed")
ok(not closed_ok, "failure closed 返回 500 并终止请求")
eq(ngx.status, 500, "failure closed 状态码")
ok(failure.stats().fail_closed >= 1, "failure fail-closed 计数")
ngx.var.waf_failure_mode = "open"
failure.init("closed")
failure.handle("not_ready", "unit-override")
ok(failure.stats().fail_open >= 2, "failure location 覆盖全局 closed")
ngx.var.waf_failure_mode = nil
failure.init("open")

------------------------------------------------------------------------
-- 8. json
------------------------------------------------------------------------

local json = require "lib.json"

eq(json.encode({ a = 1, b = "x" }), '{"a":1,"b":"x"}', "json 对象编码（键有序）")
eq(json.encode(json.array({ 1, 2, 3 })), "[1,2,3]", "json 数组编码")
eq(json.encode(json.array({})), "[]", "json 空数组编码")
-- 回归：列表字段为空时必须编码成 []，否则前端对空对象调 .forEach 会抛错
eq(json.encode({ lines = json.array({}) }), '{"lines":[]}', "json 空列表字段编码为数组")
eq(json.encode("a\"b\n"), '"a\\"b\\n"', "json 字符串转义")
eq(json.encode(true), "true", "json 布尔编码")

local dec = json.decode('{"a":1,"b":[1,2],"c":"中文"}')
eq(dec.a, 1, "json 解码数字")
eq(dec.b[2], 2, "json 解码数组")
eq(dec.c, "中文", "json 解码中文原样")
eq(json.decode('"\\u4e2d"'), "中", "json 解码 \\u 转义")
eq(json.decode("true"), true, "json 解码 true")
local nul = json.decode('{"a":null}')
ok(nul and nul.a == json.null, "json 解码 null 保留哨兵")
ok(json.decode("{bad") == nil, "json 非法输入返回 nil")
ok(json.decode("") == nil, "json 空输入返回 nil")

local round = json.decode(json.encode({ list = json.array({ "a", "b" }), n = 42 }))
eq(round.list[2], "b", "json 编解码往返数组")
eq(round.n, 42, "json 编解码往返数字")

------------------------------------------------------------------------
-- 7. settings
------------------------------------------------------------------------

local settings = require "lib.settings"

eq(settings.normalize("BlockStatus", "403"), 403, "settings int 归一化")
eq(settings.normalize("BlockStatus", 403), 403, "settings int 接受数字")
eq(settings.normalize("BlockStatus", "99"), nil, "settings int 低于下界拒绝")
eq(settings.normalize("BlockStatus", "abc"), nil, "settings int 非数字拒绝")
eq(settings.normalize("BlockStatus", "403.5"), nil, "settings int 小数拒绝")

eq(settings.normalize("WafEnable", "off"), "off", "settings onoff 归一化")
eq(settings.normalize("WafEnable", "maybe"), nil, "settings onoff 非法拒绝")
eq(settings.normalize("WafEnable", true), "on", "settings onoff 接受布尔")
eq(settings.normalize("FailureMode", "closed"), "closed", "settings enum 接受限定值")
eq(settings.normalize("FailureMode", "maybe"), nil, "settings enum 拒绝集合外取值")
eq(settings.normalize("json_max_depth", "32"), 32, "settings JSON 深度归一化")
eq(settings.normalize("json_max_depth", "0"), nil, "settings JSON 深度下界")

eq(settings.normalize("urlCCrate", "100/60"), "100/60", "settings rate 归一化")
eq(settings.normalize("urlCCrate", "0/60"), nil, "settings rate 零次拒绝")
eq(settings.normalize("urlCCrate", "abc"), nil, "settings rate 非法拒绝")

eq(settings.normalize("RulePath", "/tmp"), nil, "settings 路径类只读，拒绝写入")
eq(settings.normalize("upload_dir", "/tmp"), nil, "settings 上传目录只读")

local exts = settings.normalize("black_fileExt", "PHP, .jsp ,hta")
eq(#exts, 3, "settings extlist 条目数")
eq(exts[1], "php", "settings extlist 小写并去掉前导点")
eq(exts[2], "jsp", "settings extlist 去空格")

eq(settings.normalize("black_fileExt", "p/../../etc"), nil, "settings extlist 拒绝路径字符")

local proxies = settings.normalize("trusted_proxies", "10.0.0.0/8, 172.16.0.1-172.16.0.5")
eq(#proxies, 2, "settings iplist 解析段与区间")
eq(settings.normalize("trusted_proxies", "999.1.1.1"), nil, "settings iplist 非法 IP 拒绝")
eq(settings.normalize("trusted_proxies", "not-an-ip"), nil, "settings iplist 非 IP 拒绝")

eq(settings.normalize("unknown_key_xyz", "1"), nil, "settings 未知配置项拒绝")

local values, perrs = settings.parse("# 注释\nWafEnable=off\nBlockStatus=403\nbogus=1\n")
eq(values.WafEnable, "off", "settings 解析赋值")
eq(values.BlockStatus, "403", "settings 解析保留原始值")
eq(#perrs, 1, "settings 解析对未知项报警")

local schema_ok = true
for i = 1, #settings.schema do
    local f = settings.schema[i]
    if not f.key or not f.type or not f.group then
        schema_ok = false
    end
end
ok(schema_ok, "settings schema 每项都有 key/type/group")

local writable = settings.writable_schema()
for i = 1, #writable do
    if writable[i].type == "path" then
        ok(false, "settings 可写列表里混入了只读路径项")
    end
end

------------------------------------------------------------------------
-- 管理台只读接口。复用真实 core 与 API 入口，只替换请求和文件边界。
------------------------------------------------------------------------

do
    local core = require "lib.core"
    local api = assert(loadfile("waf/admin/api.lua"))
    local saved_config, saved_stats = package.loaded.config, shared.waf_stats
    local saved_print, saved_exit, saved_open = ngx.print, ngx.exit, io.open
    local saved_method = ngx.req.get_method
    ngx.req.get_method = function() return "GET" end
    local cfg = { RulePath = "mock/", logdir = "mock", Redirect = "off", attacklog = "on" }
    package.loaded.config = cfg

    local output
    ngx.print = function(text) output = text end
    ngx.exit = function() end
    local function get(action, q)
        ngx.var.arg_action, ngx.var.arg_q, ngx.var.arg_window = action, q, "1h"
        output = nil
        api()
        local data = assert(json.decode(output))
        assert(ngx.status == 200 and data.ok, data.error)
        return data
    end

    io.open = function() return nil end
    shared.waf_stats = new_dict()
    assert(core.init(cfg))
    -- 模拟配置已修改但尚未 reload。看板应保持当前 worker 的运行值。
    cfg.Redirect, cfg.attacklog = "on", "off"
    local dash = get("dashboard")
    eq(dash.waf.redirect, false, "看板显示当前只记录模式")
    eq(dash.waf.attacklog, true, "看板显示当前日志开关")
    eq(dash.traffic.available, true, "零流量时统计仍可用")
    eq(dash.traffic.requests, 0, "零流量计数")
    eq(dash.log.available, false, "日志不可读不影响流量统计")

    shared.waf_stats = nil
    assert(core.init(cfg))
    dash = get("dashboard")
    eq(dash.waf.redirect, true, "看板显示重新初始化后的拦截状态")
    eq(dash.waf.attacklog, false, "看板显示重新初始化后的日志开关")
    eq(dash.traffic.available, false, "未配置统计字典时标记不可用")

    -- 与前端 encodeURIComponent 和 nginx 的原始 $arg_q 对应。
    local prefix = "192.0.2.1\t[2025-01-01 12:34:56]\tGET /中文/"
    local suffix = "\tUA\t规则 测试"
    local line = prefix .. "A+B/%2F"
    local content = line .. "?private=SYNTH" .. suffix .. "\n" .. prefix .. "AB/" .. suffix .. "\n"
    io.open = function(path, mode)
        assert(path == "mock/attack.log" and mode == "rb")
        return {
            seek = function() return #content end,
            read = function() return content end,
            close = function() end,
        }
    end
    local logs = get("logs", "%2F%E4%B8%AD%E6%96%87%2FA%2BB%2F%252F")
    eq(logs.total, 1, "日志中文 URL 只解码一次，保留加号和百分号")
    eq(logs.lines[1], line .. suffix, "旧日志检索去除查询串")
    eq(get("logs", "SYNTH").total, 0, "查询串不参与日志检索")
    eq(get("logs", "%20%E6%B5%8B%E8%AF%95").total, 2, "日志中文检索")
    eq(get("logs").total, 2, "未指定过滤词时返回所有日志")

    ngx.var.arg_action, ngx.var.arg_q, ngx.var.arg_window = nil, nil, nil
    ngx.print, ngx.exit, io.open = saved_print, saved_exit, saved_open
    ngx.req.get_method = saved_method
    package.loaded.config, shared.waf_stats = saved_config, saved_stats
    statsmod.init({})
end

------------------------------------------------------------------------

assert(loadfile("tests/log-regression.lua"))()
assert(loadfile("tests/dashboard-regression.lua"))()
assert(loadfile("tests/blacklist-regression.lua"))()
assert(loadfile("tests/perf-body-regression.lua"))()
assert(loadfile("tests/perf-rule-regression.lua"))()
assert(loadfile("tests/perf-match-regression.lua"))()
assert(loadfile("tests/perf-ip-regression.lua"))()
assert(loadfile("tests/perf-request-regression.lua"))(new_dict)

if failures == 0 then
    print(("OK   %d checks passed"):format(checks))
else
    print(("FAIL %d / %d checks failed"):format(failures, checks))
end

if failures > 0 then
    error("tests failed")
end
