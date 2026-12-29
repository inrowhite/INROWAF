#!/bin/sh
# deploy/docker-entrypoint.sh —— 首次启动时生成管理台账号并校验配置。
set -eu

HTPASSWD=/etc/nginx/conf/waf/admin.htpasswd

if [ ! -f "$HTPASSWD" ]; then
    if [ -n "${WAF_ADMIN_PASSWORD:-}" ]; then
        printf '%s\n' "$WAF_ADMIN_PASSWORD" | htpasswd -i -c -B "$HTPASSWD" "${WAF_ADMIN_USER:-admin}"
        chown root:nginx "$HTPASSWD"
        chmod 640 "$HTPASSWD"
        echo "waf: 已生成管理台账号 ${WAF_ADMIN_USER:-admin}"
    else
        : > "$HTPASSWD"
        chown root:nginx "$HTPASSWD"
        chmod 640 "$HTPASSWD"
        echo "waf: 未设置 WAF_ADMIN_PASSWORD，管理台与上传接口不可用（401）" >&2
    fi
fi

unset WAF_ADMIN_PASSWORD
mkdir -p /var/log/nginx/waf /export/share/upload
if [ ! -f /etc/nginx/conf/waf/wafconf/ipblacklist ]; then
    : > /etc/nginx/conf/waf/wafconf/ipblacklist
    chown nginx:nginx /etc/nginx/conf/waf/wafconf/ipblacklist
fi
nginx -t
exec "$@"
