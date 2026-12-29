-- 按 b7ee46c 的捕获与数值计算核对字节解析器，包括旧版对异常段值的处理。
local ip = require "lib.ip"
local checks = 0

local function baseline(s)
    if type(s) ~= "string" then return nil end
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a or #a > 3 or #b > 3 or #c > 3 or #d > 3 then return nil end
    local n = tonumber(a) * 16777216.0 + tonumber(b) * 65536.0
        + tonumber(c) * 256.0 + tonumber(d)
    if n < 0.0 or n >= 4294967296.0 then return nil end
    return n
end

local function compare(s)
    checks = checks + 1
    assert(ip.v4_to_int(s) == baseline(s), "IPv4 differential " .. checks)
end

compare(nil)
for _, s in ipairs({
    false, {}, 1234, "", "unknown", "0.0.0.0", "255.255.255.255", "000.001.02.3",
    "１.2.3.4", "1.2.3.4\n", ".1.2.3.4", "1..2.3.4", "1.2.3.", "1.2.3.4.",
    "1.2.3.4:80", "2001:db8::1", "::ffff:192.0.2.1", string.rep("0", 4096) .. ".0.0.0",
}) do
    compare(s)
end

for position = 1, 4 do
    local parts = {"192", "0", "2", "1"}
    for value = 0, 1000 do
        parts[position] = tostring(value)
        compare(table.concat(parts, "."))
    end
end

-- 替换每个字节，覆盖点、数字、NUL、非 ASCII 等边界。
local sample = "1.02.003.4"
for i = 1, #sample do
    for b = 0, 255 do
        compare(sample:sub(1, i - 1) .. string.char(b) .. sample:sub(i + 1))
    end
end

local entries = {"192.0.2.7/32", "192.0.2.0/27", "192.0.2.1-192.0.2.50", "2001:db8::/32"}
local matcher = ip.build(entries)
for _, case in ipairs({
    {"192.000.02.007", 1}, {"::ffff:192.0.2.7", 1}, {"::FFFF:c000:0207", 1},
    {"192.0.2.31", 2}, {"192.0.2.32", 3}, {"192.0.2.51", 0},
    {"2001:db8::1%eth0", 4}, {"::ffff:192.0.2.0007", 0}, {"192.0.2.7\0", 0},
}) do
    for _, cached in ipairs({false, true}) do
        local numeric = cached and ip.v4_to_int(case[1]) or nil
        local hit, entry = ip.matcher_match(matcher, case[1], numeric)
        checks = checks + 1
        assert(hit == (case[2] > 0) and (entry and entry.raw) == entries[case[2]], case[1])
    end
end

print(("OK   %d IP differential checks passed"):format(checks))
