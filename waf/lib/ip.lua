-- lib/ip.lua
-- IP 地址解析与匹配（IPv4 / IPv6）。
--
-- 设计要点（相对旧实现的 2 个数量级提速）：
--   1. IPv4 全程整数比较，不做 IP -> 32 位二进制字符串的转换；
--   2. 黑白名单在加载阶段就预解析成 精确值哈希 / 有序区间 / 按掩码分组的 CIDR 哈希，
--      请求阶段只做 1 次哈希查表 + 1 次二分 + 若干次掩码查表，
--      而不是对每条名单项重复 split / 转二进制 / 逐字符比较；
--   3. IPv6 统一解析成 16 字节串，精确匹配走哈希、网段匹配按前缀长度掩码后查表；
--      ::ffff:a.b.c.d 映射地址还原成 IPv4 整数，复用现有 IPv4 名单。

local _M = {}

local math_floor = math.floor
local string_byte = string.byte
local string_match = string.match
local table_sort = table.sort
local table_insert = table.insert

-- 显式使用浮点字面量：LuaJIT 里所有数字本来就是双精度，这里只是让代码在
-- 64 位整数语义的 Lua 5.3+ 上也走浮点路径（4 字节整数类型会在这里溢出）。
local UINT32 = 4294967296.0  -- 2^32


-- 一次读取最多 3 位十进制数字及分隔符，避免四次捕获子串和 tonumber。
-- 前三段后必须紧跟点，最后一段后必须是字符串末尾（sep 为 nil）。
local function decimal_part(ip, i, sep)
    local a, b, c, d = string_byte(ip, i, i + 3)
    if not a or a < 48 or a > 57 then return nil end
    a = a - 48
    if b == sep then return a, i + 2 end
    if not b or b < 48 or b > 57 then return nil end
    a = a * 10 + b - 48
    if c == sep then return a, i + 3 end
    if not c or c < 48 or c > 57 or d ~= sep then return nil end
    return a * 10 + c - 48, i + 4
end


--- 点分十进制 IPv4 转 32 位整数。保留原有的段长和合成值范围判断。
function _M.v4_to_int(ip)
    if type(ip) ~= "string" or #ip < 7 or #ip > 15 then
        return nil
    end

    local a, i = decimal_part(ip, 1, 46)
    if not a then return nil end
    local b, j = decimal_part(ip, i, 46)
    if not b then return nil end
    local c, k = decimal_part(ip, j, 46)
    if not c then return nil end
    local d = decimal_part(ip, k, nil)
    if not d then return nil end

    local n = a * 16777216.0 + b * 65536.0 + c * 256.0 + d
    if n >= UINT32 then
        return nil
    end

    return n
end


--- 整数还原成点分十进制，仅用于日志与调试。
function _M.int_to_v4(n)
    if not n then
        return nil
    end
    local a = math_floor(n / 16777216) % 256
    local b = math_floor(n / 65536) % 256
    local c = math_floor(n / 256) % 256
    local d = n % 256
    return a .. "." .. b .. "." .. c .. "." .. d
end


--- 把 IPv6 文本解析成 16 字节串，非法返回 nil。
-- 支持 "::" 压缩、IPv4 结尾（::ffff:1.2.3.4）、%zone 后缀。
local function v6_hextets(part)
    local out = {}
    if part == "" then
        return out
    end

    for h in part:gmatch("[^:]+") do
        if h:find(".", 1, true) then
            local v4 = _M.v4_to_int(h)
            if not v4 then
                return nil
            end
            out[#out + 1] = math_floor(v4 / 65536)
            out[#out + 1] = v4 % 65536
        else
            if #h > 4 or not h:match("^%x+$") then
                return nil
            end
            out[#out + 1] = tonumber(h, 16)
        end
    end

    return out
end


function _M.v6_to_bytes(ip)
    if type(ip) ~= "string" then
        return nil
    end

    ip = ip:gsub("%%.*$", "")
    if ip == "" or #ip > 45 or ip:find("[^%x:%.]") then
        return nil
    end

    local pos = ip:find("::", 1, true)
    local left, right
    if pos then
        if ip:find("::", pos + 1, true) then
            return nil
        end
        left = ip:sub(1, pos - 1)
        right = ip:sub(pos + 2)
    else
        left, right = ip, ""
    end

    local l = v6_hextets(left)
    local r = v6_hextets(right)
    if not l or not r then
        return nil
    end

    if pos then
        local need = 8 - (#l + #r)
        if need < 1 then
            return nil
        end
        for _ = 1, need do
            l[#l + 1] = 0
        end
    elseif #l + #r ~= 8 then
        return nil
    end

    for i = 1, #r do
        l[#l + 1] = r[i]
    end
    if #l ~= 8 then
        return nil
    end

    local bytes = {}
    for i = 1, 8 do
        local v = l[i]
        bytes[i] = string.char(math_floor(v / 256), v % 256)
    end

    return table.concat(bytes)
end


--- ::ffff:a.b.c.d 形式还原成 IPv4 整数，便于复用现有 IPv4 名单。
function _M.v6_mapped_v4(bytes)
    if type(bytes) ~= "string" or #bytes ~= 16 then
        return nil
    end
    if bytes:sub(1, 10) ~= string.rep("\0", 10) then
        return nil
    end
    if bytes:sub(11, 12) ~= "\255\255" then
        return nil
    end

    local a, b = string.byte(bytes, 13), string.byte(bytes, 14)
    local c, d = string.byte(bytes, 15), string.byte(bytes, 16)
    return a * 16777216.0 + b * 65536.0 + c * 256.0 + d
end


--- 把 16 字节串按前缀长度置零，用于 CIDR 键。
function _M.v6_mask(bytes, bits)
    if type(bytes) ~= "string" or #bytes ~= 16 then
        return nil
    end
    if bits < 0 or bits > 128 then
        return nil
    end

    local full = math_floor(bits / 8)
    local rem = bits % 8
    local out = { bytes:sub(1, full) }

    if rem > 0 then
        local v = string.byte(bytes, full + 1)
        local step = 2 ^ (8 - rem)
        out[#out + 1] = string.char(math_floor(v / step) * step)
    end

    local have = #out[1] + (rem > 0 and 1 or 0)
    if have < 16 then
        out[#out + 1] = string.rep("\0", 16 - have)
    end

    return table.concat(out)
end


--- 解析任意 IP（IPv4 / IPv6），返回描述表。
function _M.parse_ip(s)
    local v4 = _M.v4_to_int(s)
    if v4 then
        return { v = 4, int = v4, raw = s }
    end

    local bytes = _M.v6_to_bytes(s)
    if not bytes then
        return nil
    end

    local mapped = _M.v6_mapped_v4(bytes)
    if mapped then
        return { v = 4, int = mapped, raw = s }
    end

    return { v = 6, bytes = bytes, raw = s }
end


function _M.is_ip(s)
    return _M.parse_ip(s) ~= nil
end


--- 把一行名单条目解析成匹配描述符。
-- 支持：单个 IPv4/IPv6、IPv4 的 a-b 区间、IPv4/IPv6 的 x/y CIDR。
-- 允许条目带 "_过期时间戳" 后缀（ipblacklist 文件的历史格式）。
function _M.parse_entry(line)
    if type(line) ~= "string" then
        return nil
    end

    local body = line:match("^(.-)_") or line

    local lo, hi = string_match(body, "^(%d+%.%d+%.%d+%.%d+)%s*-%s*(%d+%.%d+%.%d+%.%d+)$")
    if lo then
        local a = _M.v4_to_int(lo)
        local b = _M.v4_to_int(hi)
        if not a or not b then
            return nil
        end
        if a > b then
            a, b = b, a
        end
        return { kind = "range", lo = a, hi = b, raw = body }
    end

    local net, bits = string_match(body, "^(%d+%.%d+%.%d+%.%d+)%s*/%s*(%d+)$")
    if net then
        local value = _M.v4_to_int(net)
        local mask_bits = tonumber(bits)
        if not value or not mask_bits or mask_bits < 0 or mask_bits > 32 then
            return nil
        end
        local host = 2 ^ (32 - mask_bits)
        return {
            kind = "cidr",
            bits = mask_bits,
            net = value - (value % host),
            raw = body,
        }
    end

    local single = _M.v4_to_int(body)
    if single then
        return { kind = "ip", value = single, raw = body }
    end

    -- IPv6 CIDR
    local net6, bits6 = body:match("^([%x:%.]+)%s*/%s*(%d+)$")
    if net6 then
        local mask_bits = tonumber(bits6)
        local bytes = _M.v6_to_bytes(net6)
        if not bytes or not mask_bits or mask_bits < 0 or mask_bits > 128 then
            return nil
        end

        if mask_bits == 128 then
            return { kind = "ip6", value = bytes, raw = body }
        end

        return {
            kind = "cidr6",
            bits = mask_bits,
            net = _M.v6_mask(bytes, mask_bits),
            raw = body,
        }
    end

    -- 单个 IPv6
    local bytes = _M.v6_to_bytes(body)
    if bytes then
        local mapped = _M.v6_mapped_v4(bytes)
        if mapped then
            return { kind = "ip", value = mapped, raw = body }
        end
        return { kind = "ip6", value = bytes, raw = body }
    end

    return nil
end


local function range_less(x, y)
    if x.lo ~= y.lo then
        return x.lo < y.lo
    end
    return x.hi < y.hi
end


local function merge_overlapping_ranges(ranges)
    if #ranges < 2 then
        return ranges
    end

    local merged = {}
    local current = ranges[1]
    for i = 2, #ranges do
        local r = ranges[i]
        if r.lo <= current.hi then
            if r.hi > current.hi then
                current.hi = r.hi
            end
        else
            merged[#merged + 1] = current
            current = r
        end
    end
    merged[#merged + 1] = current
    return merged
end


--- 新建一个空匹配器。
function _M.new_matcher()
    return {
        exact = {},     -- int -> entry
        exact6 = {},    -- 16 字节串 -> entry
        ranges = {},    -- 按 lo 升序的 {lo=,hi=,entry=}（仅 IPv4）
        cidrs = {},     -- bits -> { net_int -> entry }
        cidr_bits = {}, -- 升序的 IPv4 掩码位数列表
        cidrs6 = {},    -- bits -> { net_bytes -> entry }
        cidr6_bits = {},-- 升序的 IPv6 掩码位数列表
        count = 0,
    }
end


--- 向匹配器加入一条已解析的条目。
function _M.matcher_add_parsed(m, entry)
    if not m or not entry then
        return false
    end

    if entry.kind == "ip" then
        if not m.exact[entry.value] then
            m.count = m.count + 1
        end
        m.exact[entry.value] = entry
        return true
    end

    if entry.kind == "ip6" then
        if not m.exact6[entry.value] then
            m.count = m.count + 1
        end
        m.exact6[entry.value] = entry
        return true
    end

    if entry.kind == "range" then
        table_insert(m.ranges, { lo = entry.lo, hi = entry.hi, entry = entry })
        m.count = m.count + 1
        return true
    end

    if entry.kind == "cidr" then
        -- /32 等价于单 IP，直接落到精确哈希，省掉请求阶段的一轮掩码计算
        if entry.bits == 32 then
            if not m.exact[entry.net] then
                m.count = m.count + 1
            end
            m.exact[entry.net] = entry
            return true
        end

        local bucket = m.cidrs[entry.bits]
        if not bucket then
            bucket = {}
            m.cidrs[entry.bits] = bucket
            table_insert(m.cidr_bits, entry.bits)
        end
        if not bucket[entry.net] then
            m.count = m.count + 1
        end
        bucket[entry.net] = entry
        return true
    end

    if entry.kind == "cidr6" then
        local bucket = m.cidrs6[entry.bits]
        if not bucket then
            bucket = {}
            m.cidrs6[entry.bits] = bucket
            table_insert(m.cidr6_bits, entry.bits)
        end
        if not bucket[entry.net] then
            m.count = m.count + 1
        end
        bucket[entry.net] = entry
        return true
    end

    return false
end


--- 从原始文本行列表构建匹配器。
function _M.build(lines)
    local m = _M.new_matcher()
    if type(lines) ~= "table" then
        return m
    end

    for i = 1, #lines do
        local entry = _M.parse_entry(lines[i])
        if entry then
            _M.matcher_add_parsed(m, entry)
        end
    end

    table_sort(m.ranges, range_less)
    m.ranges = merge_overlapping_ranges(m.ranges)
    table_sort(m.cidr_bits)
    table_sort(m.cidr6_bits)

    return m
end


--- 在有序区间里二分查找包含 value 的区间。
local function find_range(m, value)
    local ranges = m.ranges
    local n = #ranges
    if n == 0 then
        return nil
    end

    local lo, hi = 1, n
    local candidate = nil
    while lo <= hi do
        local mid = math_floor((lo + hi) / 2)
        local r = ranges[mid]
        if r.lo <= value then
            candidate = r
            lo = mid + 1
        else
            hi = mid - 1
        end
    end

    if candidate and value <= candidate.hi then
        return candidate
    end

    return nil
end


--- 匹配一个 IP 字符串。返回 matched, entry
-- ip_int 可选：调用方已经算过 IPv4 整数时直接传入；IPv6 会自行解析。
function _M.matcher_match(m, ip, ip_int)
    if not m or m.count == 0 then
        return false, nil
    end

    local value = ip_int
    local bytes6 = nil

    if value == nil then
        local parsed = _M.parse_ip(ip)
        if not parsed then
            return false, nil
        end
        if parsed.v == 4 then
            value = parsed.int
        else
            bytes6 = parsed.bytes
        end
    end

    if value == nil then
        -- IPv6：精确哈希 + 按前缀长度掩码后查表。区间匹配只支持 IPv4。
        local hit6 = m.exact6[bytes6]
        if hit6 then
            return true, hit6
        end

        for i = 1, #m.cidr6_bits do
            local bits = m.cidr6_bits[i]
            local entry = m.cidrs6[bits][_M.v6_mask(bytes6, bits)]
            if entry then
                return true, entry
            end
        end

        return false, nil
    end

    local hit = m.exact[value]
    if hit then
        return true, hit
    end

    local bits_list = m.cidr_bits
    for i = 1, #bits_list do
        local bits = bits_list[i]
        local host = 2 ^ (32 - bits)
        local net = value - (value % host)
        local entry = m.cidrs[bits][net]
        if entry then
            return true, entry
        end
    end

    local r = find_range(m, value)
    if r then
        return true, r.entry
    end

    return false, nil
end


return _M
