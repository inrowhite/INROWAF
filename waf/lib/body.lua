-- lib/body.lua
-- 任意 HTTP 方法的请求正文检测。旧版只检查 POST / PUT / PATCH，
-- GET / OPTIONS / DELETE 等方法携带正文时会直接跳过。
--
-- 覆盖范围：
--   * application/x-www-form-urlencoded —— 整段正文（含参数名）过一次 args 规则集；
--   * multipart/form-data —— 逐个 part 检查 filename 后缀（含双重后缀 x.php.jpg），
--     文本字段完整执行原文与多重解码检测；文件字段只扫描前 N 字节。
--     part 或表单字段超过上限时明确拦截，不把资源上限变成检测绕过。
--   * 其他文本类型（含 application/*+json、XML、text/plain 与未知类型）统一执行
--     原始正文 + 多重解码检测；JSON 额外递归检查解码后的对象键和字符串值，
--     并限制嵌套深度与遍历节点数；urlencoded 按表单语义把 '+' 转为空格。
--     明确的二进制媒体类型只有出现 NUL 或高比例控制字节时才跳过通用规则，
--     伪装成 application/octet-stream 的文本攻击仍会被检测。
--     multipart 同时接受 CRLF / LF 与定界符后的空格、Tab 填充；无法解析时明确拦截。
--
-- 只检查留在内存里的正文。正文超过 client_body_buffer_size 被 nginx 落临时文件
-- （含 chunked 分块传输的大正文）、或超过 post_max_size 时明确拦截，
-- 避免把资源限制变成检测绕过；/uploadFile 通过 waf_skip_body 使用独立的流式上传限制。
--
-- 全程不消费 socket、不重建请求体，正文仍由 nginx 正常转发给后端。

local _M = {}

local util = require "lib.util"
local json = require "lib.json"

local string_find = string.find
local string_sub = string.sub
local string_lower = string.lower
local table_insert = table.insert

local cfg
local args_rules
local rules_mod
local match_request


local BLOCKED_EXT_FALLBACK = { php = true, jsp = true, hta = true }

local BINARY_MEDIA_TYPES = {
    ["application/octet-stream"] = true,
    ["application/protobuf"] = true,
    ["application/x-protobuf"] = true,
    ["application/grpc"] = true,
    ["application/grpc+proto"] = true,
    ["application/pdf"] = true,
    ["application/zip"] = true,
    ["application/gzip"] = true,
    ["application/x-gzip"] = true,
    ["application/x-tar"] = true,
    ["application/wasm"] = true,
}

local BINARY_MEDIA_PREFIXES = { "image/", "audio/", "video/", "font/" }

local function is_binary_body(media_type, body)
    local known = BINARY_MEDIA_TYPES[media_type]
    if not known then
        for i = 1, #BINARY_MEDIA_PREFIXES do
            if media_type:sub(1, #BINARY_MEDIA_PREFIXES[i]) == BINARY_MEDIA_PREFIXES[i] then
                known = true
                break
            end
        end
    end
    if not known then
        return false
    end

    local len = math.min(#body, 4096)
    local controls = 0
    for i = 1, len do
        local b = body:byte(i)
        if b == 0 then
            return true
        end
        if (b < 32 and b ~= 9 and b ~= 10 and b ~= 13) or b == 127 then
            controls = controls + 1
        end
    end

    -- 仅对明显的二进制内容跳过，文本即使伪装成 octet-stream 仍必须检测。
    return len > 0 and controls * 20 >= len
end


function _M.init(config, args_rules_obj, rules, matcher)
    rules_mod = rules
    args_rules = args_rules_obj
    match_request = matcher or function(rules_obj, subject)
        return rules_mod.match(rules_obj, subject)
    end

    cfg = {
        max_size = config.post_max_size or 262144,
        scan_prefix = config.body_scan_prefix or 4096,
        max_parts = config.multipart_max_parts or 64,
        max_fields = config.form_max_fields or 512,
        json_max_depth = config.json_max_depth or 32,
        json_max_fields = config.json_max_fields or 1024,
    }

    local exts = config.black_fileExt
    if type(exts) ~= "table" or #exts == 0 then
        _M.ext_set = BLOCKED_EXT_FALLBACK
    else
        local set = {}
        for i = 1, #exts do
            set[string_lower(tostring(exts[i]))] = true
        end
        _M.ext_set = set
    end

    return true
end


--- 取出文件名里所有后缀段，小写。
--- "shell.php.jpg" -> { "jpg", "php", "shell" }
--- 双重后缀必须逐段检查，否则 x.php.jpg 这类命名会绕过只取最后一段的判断。
function _M.filename_exts(name)
    local out = {}
    if type(name) ~= "string" or name == "" then
        return out
    end

    local base = name:match("\\([^\\]+)$") or name
    local seg = #base

    for pos = #base, 1, -1 do
        if base:byte(pos) == 46 then  -- '.'
            table_insert(out, string_lower(base:sub(pos + 1, seg)))
            seg = pos - 1
        end
    end

    return out
end


function _M.ext_blocked(name)
    local exts = _M.filename_exts(name)
    for i = 1, #exts do
        if _M.ext_set[exts[i]] then
            return exts[i]
        end
    end
    return nil
end


local function get_boundary(content_type)
    if type(content_type) ~= "string" then
        return nil
    end

    -- 参数名大小写不敏感（boundary 值本身不能 lower，仍按原文保留）
    local b = content_type:match("[;%s]%s*[Bb][Oo][Uu][Nn][Dd][Aa][Rr][Yy]=([^;%s]+)")
    if not b then
        return nil
    end

    if b:sub(1, 1) == '"' then
        b = b:sub(2)
    end
    if #b > 0 and b:sub(-1) == '"' then
        b = b:sub(1, -2)
    end

    if b == "" then
        return nil
    end

    return b
end


--- 从 part 头块里抠出 name= 与 filename=。
--- name 的模式带前导分隔符，否则 filename="x" 会被误当成 name。
local function parse_content_disposition(header_block)
    local line = header_block:match("[Cc]ontent%-[Dd]isposition:([^\r\n]*)")
    if not line then
        return nil, nil
    end

    local filename = line:match('[%s;]%s*filename="([^"]*)"')
    if not filename then
        filename = line:match('^%s*filename="([^"]*)"')
    end
    if not filename then
        filename = line:match('[%s;]%s*filename=([^;%s]+)')
    end

    local name = line:match('[%s;]name="([^"]*)"')
    if not name then
        name = line:match('^%s*name="([^"]*)"')
    end

    if filename then
        filename = filename:match("([^/\\]+)$")
    end

    return name, filename
end


local function find_multipart_delimiter(body, delim, pos)
    local search = pos
    while true do
        local start = string_find(body, delim, search, true)
        if not start then
            return nil, nil, nil
        end

        if start == 1 or body:byte(start - 1) == 10 then
            local p = start + #delim
            local closing = string_sub(body, p, p + 1) == "--"
            if closing then
                p = p + 2
            end
            while body:byte(p) == 32 or body:byte(p) == 9 do
                p = p + 1
            end

            if body:byte(p) == 10 then
                return start, closing, p + 1
            end
            if closing and p > #body then
                return start, true, p
            end
        end

        search = start + 1
    end
end


local function check_multipart(body, boundary)
    -- 同时接受 CRLF 与 LF。归一化只用于检测，不会修改转发给后端的正文。
    body = body:gsub("\r\n", "\n")
    local delim = "--" .. boundary
    local pos = 1
    local parts = 0

    while true do
        local start, closing, part_start = find_multipart_delimiter(body, delim, pos)
        if not start then
            return true, "malformed multipart body: delimiter not found", "post-body"
        end
        if closing then
            return false, nil, nil
        end
        if parts >= cfg.max_parts then
            return true, "multipart part limit exceeded", "post-body"
        end

        local next_at = find_multipart_delimiter(body, delim, part_start)
        if not next_at then
            return true, "malformed multipart body: closing delimiter not found", "post-body"
        end

        parts = parts + 1
        local header_end = string_find(body, "\n\n", part_start, true)
        if not header_end or header_end > next_at then
            return true, "malformed multipart part headers", "post-body"
        end

        local header_block = string_sub(body, part_start, header_end - 1)
        local content = string_sub(body, header_end + 2, next_at - 2)
        local field, filename = parse_content_disposition(header_block)

        if filename then
            local bad = _M.ext_blocked(filename)
            if bad then
                return true, "blocked file extension: " .. bad, "upload-ext"
            end
        end

        local sample = content
        if filename and #sample > cfg.scan_prefix then
            sample = string_sub(sample, 1, cfg.scan_prefix)
        end

        if not filename and field then
            sample = field .. "=" .. sample
        end

        local hit, rule = match_request(args_rules, sample)
        if hit then
            return true, rule, "post-body"
        end

        if not filename and util.has_variants(sample) then
            local chain = util.decode_chain(sample, 8)
            for i = 1, #chain do
                hit, rule = match_request(args_rules, chain[i])
                if hit then
                    return true, rule, "post-body"
                end
            end
        end

        pos = next_at
    end
end


local function json_depth_within(text, max_depth)
    local depth, i = 0, 1
    while i <= #text do
        local b = text:byte(i)
        if b == 34 then
            -- 连续反斜杠为偶数时，引号才结束字符串。格式错误留给解码器处理。
            repeat
                i = string_find(text, '"', i + 1, true)
                if not i then return true end
                local first = i
                while text:byte(first - 1) == 92 do first = first - 1 end
            until (i - first) % 2 == 0
        elseif b == 123 or b == 91 then
            depth = depth + 1
            if depth > max_depth then
                return false
            end
        elseif b == 125 or b == 93 then
            depth = depth - 1
        end
        i = i + 1
    end
    return true
end


-- 每个简单 JSON 转义至少产生下列字节之一。含 Unicode 转义时整份
-- JSON 按常规检测。其余情形仅对能证明逐字节未变的字符串复用原文预筛。
local ESCAPED_BYTES = '["\\/\b\f\n\r\t]'

local function match_json_string(value, state)
    if state.covered and (not state.escapes or not string_find(value, ESCAPED_BYTES)) then
        return false, nil
    end
    local hit, rule = match_request(args_rules, value)
    if hit or not util.has_variants(value) then
        return hit, rule
    end
    local chain = util.decode_chain(value, 8)
    for i = 1, #chain do
        hit, rule = match_request(args_rules, chain[i])
        if hit then
            return true, rule
        end
    end
    return false, nil
end


local function check_json_value(value, depth, state)
    state.nodes = state.nodes + 1
    if state.nodes > cfg.json_max_fields then
        return true, "json field limit exceeded"
    end
    if depth > cfg.json_max_depth then
        return true, "json depth limit exceeded"
    end

    if type(value) == "string" then
        return match_json_string(value, state)
    end
    if type(value) ~= "table" or value == json.null then
        return false, nil
    end

    for key, child in pairs(value) do
        if type(key) == "string" then
            state.nodes = state.nodes + 1
            if state.nodes > cfg.json_max_fields then
                return true, "json field limit exceeded"
            end
            local hit, rule = match_json_string(key, state)
            if hit then
                return true, rule
            end
        end
        local hit, rule = check_json_value(child, depth + 1, state)
        if hit then
            return true, rule
        end
    end
    return false, nil
end


local function check_json(body, excluded)
    if not json_depth_within(body, cfg.json_max_depth) then
        return true, "json depth limit exceeded"
    end

    local ok, decoded = pcall(json.decode, body)
    if not ok or decoded == nil then
        return false, nil
    end
    -- 未转义的键和值逐字节包含在原文中，外围双引号同样保留词边界。
    -- 只有已核对的长字段预筛排除全部候选时才可复用这次检查。
    -- 仍按解码结果遍历每个节点，保留重复键、null、深度和节点预算的语义。
    local covered = excluded == true and not string_find(body, "%", 1, true)
    local escapes = covered and string_find(body, "\\", 1, true)
    if escapes and string_find(body, "\\u", escapes, true) then covered = false end
    return check_json_value(decoded, 1, { nodes = 0, covered = covered, escapes = escapes })
end


local function skip_body_value()
    return ngx.var.waf_skip_body
end


--- 检测当前请求正文。返回 true, 规则描述, 类型 表示命中。
function _M.check()
    -- /uploadFile 这类 content_by_lua 的流式上传处理需要自己消费 raw body socket，
    -- 外层不能先 read_body，否则 socket 已被读过。这些 location 在 nginx.conf 里
    -- 用 set $waf_skip_body 1; 声明，由处理脚本自己做文件名/后缀校验。
    -- ngx.var 访问未定义变量会抛错，这里兜一层。
    local skip_ok, skip = pcall(skip_body_value)
    if skip_ok and skip == "1" then
        return false, nil, nil
    end

    -- 所有方法都读取正文。只有确实取得正文后才需要查询媒体类型。
    local length = tonumber(ngx.var.http_content_length)
    if length and length > cfg.max_size then
        return true, "post body exceeds inspection limit", "post-body"
    end

    ngx.req.read_body()
    local body = ngx.req.get_body_data()

    if not body or body == "" then
        -- 正文超过 client_body_buffer_size 会被 nginx 落临时文件，get_body_data
        -- 返回 nil；chunked 分块传输没有 Content-Length，同样可能走到这里。
        -- 只按 Content-Length 判断会让 chunked 大正文整段跳过检测（fail-open）。
        -- 判定依据（命中任一即视为"确有正文却取不到"，拦截）：
        --   1) 正文落在临时文件里（body_file 非空），Content-Length / chunked 都适用；
        --   2) 声明了 Content-Length；3) 声明了 Transfer-Encoding。
        -- 三者皆无则视为本就无正文，放行。
        local body_file = ngx.req.get_body_file and ngx.req.get_body_file()
        local te = ngx.var.http_transfer_encoding
        local has_body = (body_file and body_file ~= "")
            or (length and length > 0)
            or (type(te) == "string" and te ~= "")
        if has_body then
            _M.skipped = (_M.skipped or 0) + 1
            return true, "post body unavailable for inspection", "post-body"
        end
        return false, nil, nil
    end

    if #body > cfg.max_size then
        return true, "post body exceeds inspection limit", "post-body"
    end

    -- 缺失类型仍做通用检测。只对媒体类型转小写，保留 boundary 的原始大小写。
    local content_type = ngx.var.http_content_type
    if type(content_type) ~= "string" then
        content_type = ""
    end
    local media_type = string_lower(content_type:match("^%s*([^;%s]+)") or "")
    if media_type == "multipart/form-data" then
        local boundary = get_boundary(content_type)
        if not boundary then
            return true, "multipart boundary missing", "post-body"
        end
        return check_multipart(body, boundary)
    end

    local is_form = media_type == "application/x-www-form-urlencoded"
    if is_binary_body(media_type, body) then
        return false, nil, nil
    end
    if is_form then
        local fields = 1
        local sep = string_find(body, "&", 1, true)
        while sep do
            fields = fields + 1
            if fields > cfg.max_fields then
                return true, "form field limit exceeded", "post-body"
            end
            sep = string_find(body, "&", sep + 1, true)
        end
    end

    -- JSON（含 +json）、XML、文本和未知类型都做通用检测，避免后端支持的
    -- 媒体类型比 WAF 白名单更多时形成绕过。
    local hit, rule, _, excluded = match_request(args_rules, body)
    if hit then
        return true, rule, "post-body"
    end

    if util.has_variants(body, is_form) then
        local chain = is_form and util.form_decode_chain(body, 8) or util.decode_chain(body, 8)
        for i = 1, #chain do
            hit, rule = match_request(args_rules, chain[i])
            if hit then
                return true, rule, "post-body"
            end
        end
    end

    if media_type == "application/json" or media_type:match("%+json$") then
        hit, rule = check_json(body, excluded)
        if hit then
            return true, rule, "post-body"
        end
    end

    return false, nil, nil
end


return _M
