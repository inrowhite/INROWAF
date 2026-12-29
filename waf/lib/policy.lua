-- 规则级例外：rule_id|field|path，path 支持精确匹配和末尾 * 前缀匹配。

local util = require "lib.util"

local _M = {}

local FIELDS = {
    ["*"] = true,
    url = true,
    args = true,
    cookie = true,
    ["user-agent"] = true,
    header = true,
    ["post-body"] = true,
}


function _M.parse_line(line)
    if type(line) ~= "string" then
        return nil, "例外必须是字符串"
    end

    local id, field, path = line:match("^([^|]+)|([^|]+)|(.*)$")
    id = util.trim(id)
    field = util.trim(field)
    path = util.trim(path)

    if not id or not id:match("^%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x$") then
        return nil, "规则 ID 必须是规则模拟器显示的 16 位十六进制值"
    end
    field = field:lower()
    if not FIELDS[field] then
        return nil, "不支持的检测字段: " .. field
    end
    if path == "" or #path > 512 or path:find("[%c]") then
        return nil, "路径为空、过长或包含控制字符"
    end
    if path ~= "*" and path:sub(1, 1) ~= "/" then
        return nil, "路径必须以 / 开头，或使用 * 匹配全部"
    end

    local entry = { id = id:lower(), field = field, path = path }
    if path ~= "*" and path:sub(-1) == "*" then
        entry.prefix = path:sub(1, -2)
    end
    return entry
end


function _M.compile(lines)
    local by_id = {}
    local rejected = {}
    local total = 0

    for i = 1, #lines do
        local entry, err = _M.parse_line(lines[i])
        if entry then
            by_id[entry.id] = by_id[entry.id] or {}
            local list = by_id[entry.id]
            list[#list + 1] = entry
            total = total + 1
        else
            rejected[#rejected + 1] = tostring(lines[i]) .. " -> " .. tostring(err)
        end
    end

    return { by_id = by_id, total = total, rejected = rejected }
end


function _M.allows(compiled, id, field, path)
    if not compiled or not id then
        return false
    end
    local entries = compiled.by_id[id]
    if not entries then
        return false
    end

    for i = 1, #entries do
        local entry = entries[i]
        if entry.field == "*" or entry.field == field then
            if entry.path == "*" or entry.path == path then
                return true
            end
            if entry.prefix and type(path) == "string"
                and path:sub(1, #entry.prefix) == entry.prefix then
                return true
            end
        end
    end
    return false
end


return _M
