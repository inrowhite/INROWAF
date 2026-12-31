local core = require("lib.core")
local statsmod = require("lib.stats")
local s = core.stats()

local total, blocked = statsmod.totals(288)   -- 最近 24 小时（5 分钟桶）

local out = {}
local function add(line) out[#out + 1] = line end

add("# HELP waf_up WAF ready and not degraded")
add("# TYPE waf_up gauge")
add(string.format("waf_up %d", (s.ready and not s.degraded) and 1 or 0))
add(string.format("waf_enabled %d", s.enabled and 1 or 0))
add(string.format("waf_stats_available %d", ngx.shared.waf_stats and 1 or 0))
add("# TYPE waf_redirect gauge")
add(string.format("waf_redirect %d", s.redirect and 1 or 0))
add("# TYPE waf_attacklog gauge")
add(string.format("waf_attacklog %d", s.attacklog and 1 or 0))
add("# TYPE waf_log_disabled gauge")
add(string.format("waf_log_disabled %d", s.log and s.log.disabled and 1 or 0))
add(string.format("waf_degraded %d", s.degraded and 1 or 0))

add("# TYPE waf_rules gauge")
add(string.format('waf_rules{field="url"} %d', s.rules.url))
add(string.format('waf_rules{field="args"} %d', s.rules.args))
add(string.format('waf_rules{field="ua"} %d', s.rules.ua))
add(string.format('waf_rules{field="cookie"} %d', s.rules.cookie))

add("# TYPE waf_requests_24h gauge")
add(string.format("waf_requests_24h %d", total))
add("# TYPE waf_blocked_24h gauge")
add(string.format("waf_blocked_24h %d", blocked))

add("# TYPE waf_blacklist gauge")
add(string.format('waf_blacklist{source="local"} %d', s.banned_count or s.local_entries or 0))
add(string.format('waf_blacklist{source="redis"} %d', s.rdb_entries or 0))
add(string.format('waf_blacklist_partial{source="local"} %d', s.banned_count_partial and 1 or 0))
add(string.format('waf_blacklist_partial{source="redis"} %d', s.rdb_entries_partial and 1 or 0))
add(string.format("waf_blacklist_sampled_at_seconds %d", s.banned_count_at or 0))
add("# TYPE waf_redis_enabled gauge")
add(string.format("waf_redis_enabled %d", s.redis_enabled and 1 or 0))
add("# TYPE waf_redis_last_success_seconds gauge")
add(string.format("waf_redis_last_success_seconds %d", s.redis_last_success or 0))
add("# TYPE waf_redis_sync_errors_total counter")
add(string.format("waf_redis_sync_errors_total %d", s.redis_sync_errors or 0))

add("# TYPE waf_dict_used_bytes gauge")
for name, d in pairs(s.dicts or {}) do
    add(string.format('waf_dict_used_bytes{dict="%s"} %d', name, d.used))
    add(string.format('waf_dict_capacity_bytes{dict="%s"} %d', name, d.capacity))
end

add("# TYPE waf_log_dropped counter")
add(string.format("waf_log_dropped %d", (s.log and s.log.dropped) or 0))
add("# HELP waf_regex_errors_total PCRE runtime errors; detection may have fallen back to individual rules")
add("# TYPE waf_regex_errors_total counter")
add(string.format("waf_regex_errors_total %d", (s.regex and s.regex.runtime_errors) or 0))

add("# HELP waf_failures_total WAF internal failures")
add("# TYPE waf_failures_total counter")
add(string.format("waf_failures_total %d", (s.failures and s.failures.total) or 0))
add("# HELP waf_failopen_total Requests allowed because of WAF internal failures")
add("# TYPE waf_failopen_total counter")
add(string.format("waf_failopen_total %d", (s.failures and s.failures.fail_open) or 0))
add("# HELP waf_failclosed_total Requests rejected because of WAF internal failures")
add("# TYPE waf_failclosed_total counter")
add(string.format("waf_failclosed_total %d", (s.failures and s.failures.fail_closed) or 0))

ngx.print(table.concat(out, "\n"), "\n")
