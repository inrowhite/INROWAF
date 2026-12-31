#!/bin/sh
# 将 INROWAF 安装到系统目录（需要 root）。
# 只复制 WAF 代码和创建目录，不覆盖已有 nginx.conf；配置合并请人工完成。
set -eu

[ "$(id -u)" = "0" ] || { echo "请用 root 运行" >&2; exit 1; }

SRC=$(cd "$(dirname "$0")/.." && pwd)
WAF_DIR=${WAF_DIR:-/etc/nginx/conf/waf}
LOG_DIR=${LOG_DIR:-/var/log/nginx/waf}
UPLOAD_DIR=${UPLOAD_DIR:-/export/share/upload}
LUALIB_DIR=${LUALIB_DIR:-/etc/nginx/lualib}
NGINX_CONF=${NGINX_CONF:-/etc/nginx/nginx.conf}
WAF_USER=${WAF_USER:-nginx}
id "$WAF_USER" >/dev/null 2>&1 || { echo "用户 $WAF_USER 不存在，请先创建或用 WAF_USER 指定 nginx 运行用户"; exit 1; }

echo "==> 创建目录"
mkdir -p "$WAF_DIR" "$LOG_DIR" "$UPLOAD_DIR"

echo "==> 复制 INROWAF 代码到 $WAF_DIR"
# 只安装发布文件，保留目标目录已有的认证、运行配置和封禁数据。
mkdir -p "$WAF_DIR/lib" "$WAF_DIR/admin" "$WAF_DIR/wafconf"
cp "$SRC/LICENSE" "$SRC/THIRD_PARTY_NOTICES.md" "$WAF_DIR/"
for name in config.lua init.lua metrics.lua redis.lua upfile.lua upload.lua waf.lua waf.html; do
    cp "$SRC/waf/$name" "$WAF_DIR/"
done
for name in blacklist.lua body.lua core.lua dashboard.lua failure.lua ip.lua json.lua log.lua native.lua policy.lua rules.lua settings.lua stats.lua util.lua; do
    cp "$SRC/waf/lib/$name" "$WAF_DIR/lib/"
done
for name in api.lua app.js index.html INROWAF.svg style.css ui-utils.js; do
    cp "$SRC/waf/admin/$name" "$WAF_DIR/admin/"
done
for name in args cookie hostwhitelist ipwhitelist ruleallowlist url user-agent; do
    cp "$SRC/waf/wafconf/$name" "$WAF_DIR/wafconf/"
done
touch "$WAF_DIR/wafconf/ipblacklist"

echo "==> 设置权限"
chown -R "$WAF_USER:$WAF_USER" "$LOG_DIR" "$UPLOAD_DIR"
chmod 750 "$LOG_DIR" "$UPLOAD_DIR"
# 管理台需要写 wafconf（规则/名单/配置）
chown -R "$WAF_USER:$WAF_USER" "$WAF_DIR/wafconf"
chmod -R u+rw "$WAF_DIR/wafconf"

if [ ! -f "$WAF_DIR/admin.htpasswd" ]; then
    if command -v htpasswd >/dev/null 2>&1; then
        echo "==> 生成管理台账号（admin）"
        htpasswd -c -B "$WAF_DIR/admin.htpasswd" admin
    else
        echo "!! 未找到 htpasswd，请先安装 httpd-tools/apache2-utils 后执行："
        echo "   htpasswd -c -B $WAF_DIR/admin.htpasswd admin"
    fi
fi
if [ -f "$WAF_DIR/admin.htpasswd" ]; then
    chown "root:$WAF_USER" "$WAF_DIR/admin.htpasswd"
    chmod 640 "$WAF_DIR/admin.htpasswd"
fi

if [ ! -f "$LUALIB_DIR/resty/core.lua" ]; then
    echo "!! 未找到 $LUALIB_DIR/resty/core.lua"
    echo "   ngx_lua >= 0.10.16 需要 lua-resty-core；请先执行："
    echo "   deploy/build-tengine-2.3.3.sh   （Tengine 2.3.3 + ngx_lua 0.10.20）"
    echo "   或把 lua-resty-core 的 resty/ 目录放到 $LUALIB_DIR/ 下"
fi

if [ -f "$NGINX_CONF" ] && [ ! -e "$NGINX_CONF.waf-bak" ]; then
    (umask 077 && cp "$NGINX_CONF" "$NGINX_CONF.waf-bak")
    echo "==> 已备份原配置到 $NGINX_CONF.waf-bak"
fi

if [ -f "$NGINX_CONF" ]; then
    for marker in "lua_shared_dict waf_stats" "location /myfiles/" "waf_regex_errors_total" "waf_failopen_total" \
                  "waf_redirect" "waf_redis_sync_errors_total" 'map $request_uri $waf_log_path' 'map $http_referer $waf_log_referer'; do
        if ! grep -Fq "$marker" "$NGINX_CONF"; then
            echo "!! $NGINX_CONF 缺少 '$marker'，请同步仓库 nginx.conf 的对应配置" >&2
        fi
    done
    if command -v python3 >/dev/null 2>&1; then
        if ! python3 "$SRC/deploy/check-config.py" "$NGINX_CONF"; then
            echo "!! 请逐项确认上述 location；可能绕过 access 阶段的业务不能直接上线" >&2
        fi
    fi
fi

cat <<EOF

安装完成。还需要：
  1. 按仓库 nginx.conf 合并 http 段（lua_shared_dict / init_by_lua_file /
     init_worker_by_lua_block / access_by_lua_file / 管理台 location），
     尤其是新增的 lua_shared_dict waf_stats；
  2. 按需修改 $WAF_DIR/config.lua 里的路径（默认就是上面这些目录）；
  3. nginx -t && nginx -s reload；
  4. curl -s http://127.0.0.1/waf-status 应看到 ready=1、degraded=0、规则数 > 0。

升级时不要只复制 waf/ 目录：alias、安全响应与 metrics 位于 nginx.conf；
使用 systemd 时还要同步 deploy/nginx-waf.service 并执行 daemon-reload。

EOF
