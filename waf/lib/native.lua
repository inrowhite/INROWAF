-- 仅接受代码配置指定的绝对路径。库加载及 ABI 检查发生在初始化阶段。
local M = {}
function M.open(path)
    local ffi = require "ffi"
    assert(type(path) == "string" and (path:sub(1,1) == "/" or path:match("^%a:/"))
        and not path:find("\0",1,true), "absolute library path required")
    ffi.cdef[[
        int inrowaf_scan_abi(void);
        int inrowaf_scan_v1(const unsigned char *, size_t, const uint8_t *, size_t,
                            const uint32_t *, size_t);
    ]]
    local lib = ffi.load(path)
    assert(lib.inrowaf_scan_abi() == 1, "incompatible scanner ABI")
    local function compile(tokens)
        local fold = ffi.new("uint8_t[256]")
        local suffix = ffi.new("uint32_t[16384]")
        for i = 1, 127 do fold[i] = i >= 65 and i <= 90 and i + 32 or i end
        for i = 9, 13 do fold[i] = 32 end
        -- 命令前的两种分隔符共用一类。输入与必要片段同时归一化，
        -- 避免两条等价后缀冲突后退化为只检查最后两个字节。
        fold[59] = 32
        local ordered = {}
        for i, token in ipairs(tokens) do ordered[i] = token end
        table.sort(ordered, function(a,b)
            return #a < #b or (#a == #b and a < b)
        end)
        for _, token in ipairs(ordered) do
            assert(#token > 0 and not token:find("[^ -~]") and token:lower() == token)
            token = token:gsub(";", " ")
            if #token == 1 then
                local a = token:byte()
                for i = 1, 127 do if fold[i] == a then fold[i] = 0 end end
            else
                -- 短片段先占位。长片段可选择任意连续四字节，冲突时尝试下一个窗口。
                local key, mark
                for pos = 1, math.max(1, #token - 3) do
                    local a,b,c,d = token:byte(pos,pos+3)
                    key = d and c*128+d or c and b*128+c or a*128+b
                    mark = d and 65536+a*128+b or c and 256+a or 1
                    if suffix[key] == 0 or suffix[key] == mark then break end
                    mark = 1
                end
                suffix[key] = mark
            end
        end
        return function(text)
            return lib.inrowaf_scan_v1(text, #text, fold, 256, suffix, 16384)
        end
    end
    local test = compile({"a", "bc", "def", "ghij", "k l"})
    assert(test("xyz") == 0 and test("A") == 1 and test("BC") == 1 and test("def") == 1
        and test("Ghij") == 1 and test("k\tl") == 1 and test("\0") == 1 and test("中文") == 1)
    local separators = compile({";id"," id",";bash"," bash"})
    assert(separators("sid=1") == 0 and separators("base") == 0
        and separators(";ID") == 1 and separators(" id") == 1
        and separators(";bash") == 1 and separators(" BASH") == 1)
    return compile
end
return M
