#!/usr/bin/env bash
# deploy/build-tengine-2.3.3.sh
#
# 构建 Tengine 2.3.3 + ngx_lua 0.10.20 + lua-resty-core 0.1.22 + LuaJIT。
#
# 为什么不用 Tengine 2.3.3 自带的 ngx_lua：
#   2.3.3 自带 0.10.14，不支持在 init_by_lua 里使用 ngx.re，
#   本项目启动时规则会被全部剔除（/waf-status 显示 degraded=1、规则数 0）。
#   0.10.20 起支持，且仍兼容 nginx 1.18（Tengine 2.3.3 内核）。
#
# 依赖（Debian/Ubuntu）：
#   apt-get install -y build-essential libpcre3-dev zlib1g-dev libssl-dev curl
# RHEL/CentOS：
#   yum install -y gcc make pcre-devel zlib-devel openssl-devel curl
#
# 用法：
#   sudo ./deploy/build-tengine-2.3.3.sh
#
# 可覆盖的环境变量：
#   TENGINE_PREFIX  默认 /etc/nginx          （--prefix）
#   NGINX_SBIN      默认 /usr/sbin/nginx     （--sbin-path）
#   LUAJIT_PREFIX   默认 /usr/local/luajit   （已存在则复用，不重复编译）
#   LUALIB_DIR      默认 $TENGINE_PREFIX/lualib
#   LOG_DIR         默认 /var/log/nginx
#   CACHE_DIR       默认 /var/cache/nginx
#   PID_PATH        默认 /run/nginx.pid
#   BUILD_DIR       默认 /usr/local/src/ngx-lua-waf-build
#   CC_OPT_EXTRA / LD_OPT_EXTRA              追加编译/链接参数（如自定义 pcre 路径）
#   JOBS            默认 nproc
set -euo pipefail

TENGINE_VERSION=${TENGINE_VERSION:-2.3.3}
OPENRESTY_VERSION=${OPENRESTY_VERSION:-1.19.9.1}
NGX_LUA_VERSION=${NGX_LUA_VERSION:-0.10.20}
RESTY_CORE_VERSION=${RESTY_CORE_VERSION:-0.1.22}
RESTY_LRU_VERSION=${RESTY_LRU_VERSION:-0.11}

TENGINE_PREFIX=${TENGINE_PREFIX:-/etc/nginx}
NGINX_SBIN=${NGINX_SBIN:-/usr/sbin/nginx}
LUAJIT_PREFIX=${LUAJIT_PREFIX:-/usr/local/luajit}
LUALIB_DIR=${LUALIB_DIR:-$TENGINE_PREFIX/lualib}
LOG_DIR=${LOG_DIR:-/var/log/nginx}
CACHE_DIR=${CACHE_DIR:-/var/cache/nginx}
PID_PATH=${PID_PATH:-/run/nginx.pid}
BUILD_DIR=${BUILD_DIR:-/usr/local/src/ngx-lua-waf-build}
JOBS=${JOBS:-$(nproc 2>/dev/null || echo 2)}
CC_OPT_EXTRA=${CC_OPT_EXTRA:-}
LD_OPT_EXTRA=${LD_OPT_EXTRA:-}

TENGINE_TARBALL="https://tengine.taobao.org/download/tengine-${TENGINE_VERSION}.tar.gz"
OPENRESTY_TARBALL="https://openresty.org/download/openresty-${OPENRESTY_VERSION}.tar.gz"

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

for bin in curl tar make gcc; do
    command -v "$bin" >/dev/null 2>&1 || die "缺少 $bin，请先安装编译依赖"
done

# 路径可写性检查（不强制 root，方便装到用户目录做验证）
mkdir -p "$BUILD_DIR" 2>/dev/null || die "无法创建 $BUILD_DIR（需要权限）"
[ -w "$BUILD_DIR" ] || die "$BUILD_DIR 不可写"
mkdir -p "$(dirname "$NGINX_SBIN")" 2>/dev/null || die "无法创建 $(dirname "$NGINX_SBIN")"
[ -w "$(dirname "$NGINX_SBIN")" ] || die "$(dirname "$NGINX_SBIN") 不可写（需要 root？）"

cd "$BUILD_DIR"

say "下载 Tengine ${TENGINE_VERSION}"
if [ ! -d "tengine-${TENGINE_VERSION}" ]; then
    curl -fsSL "$TENGINE_TARBALL" | tar xz
fi

say "下载 OpenResty ${OPENRESTY_VERSION}（只取 ngx_lua / resty-core / LuaJIT）"
if [ ! -d "openresty-${OPENRESTY_VERSION}" ]; then
    curl -fsSL "$OPENRESTY_TARBALL" | tar xz
fi

OR_DIR="$BUILD_DIR/openresty-${OPENRESTY_VERSION}"
NGX_LUA_DIR="$OR_DIR/bundle/ngx_lua-${NGX_LUA_VERSION}"
RESTY_CORE_DIR="$OR_DIR/bundle/lua-resty-core-${RESTY_CORE_VERSION}"
RESTY_LRU_DIR="$OR_DIR/bundle/lua-resty-lrucache-${RESTY_LRU_VERSION}"
LUAJIT_DIR=$(find "$OR_DIR/bundle" -maxdepth 1 -type d -name 'LuaJIT-*' | head -1)

[ -d "$NGX_LUA_DIR" ] || die "找不到 $NGX_LUA_DIR（检查 OpenResty 版本）"
[ -d "$RESTY_CORE_DIR" ] || die "找不到 $RESTY_CORE_DIR"
[ -d "$RESTY_LRU_DIR" ] || die "找不到 $RESTY_LRU_DIR"
[ -n "$LUAJIT_DIR" ] || die "找不到 OpenResty bundle 里的 LuaJIT 源码"

if [ -f "$LUAJIT_PREFIX/lib/libluajit-5.1.so" ]; then
    say "复用已有 LuaJIT: $LUAJIT_PREFIX"
else
    say "编译 LuaJIT（OpenResty 分支）"
    make -C "$LUAJIT_DIR" -j"$JOBS"
    make -C "$LUAJIT_DIR" install PREFIX="$LUAJIT_PREFIX"
fi

say "安装 lua-resty-core / lrucache 到 $LUALIB_DIR"
mkdir -p "$LUALIB_DIR/resty" "$CACHE_DIR"
cp -r "$RESTY_CORE_DIR/lib/resty/." "$LUALIB_DIR/resty/"
cp -r "$RESTY_LRU_DIR/lib/resty/." "$LUALIB_DIR/resty/"

say "配置 Tengine ${TENGINE_VERSION} + ngx_lua ${NGX_LUA_VERSION}"
cd "tengine-${TENGINE_VERSION}"
[ -x ./configure ] || die "Tengine 源码不完整"

LUAJIT_INC="$LUAJIT_PREFIX/include/luajit-2.1" \
LUAJIT_LIB="$LUAJIT_PREFIX/lib" \
./configure \
    --prefix="$TENGINE_PREFIX" \
    --sbin-path="$NGINX_SBIN" \
    --conf-path="$TENGINE_PREFIX/nginx.conf" \
    --pid-path="$PID_PATH" \
    --error-log-path="$LOG_DIR/error.log" \
    --http-log-path="$LOG_DIR/access.log" \
    --http-client-body-temp-path="$CACHE_DIR/client_temp" \
    --http-proxy-temp-path="$CACHE_DIR/proxy_temp" \
    --http-fastcgi-temp-path="$CACHE_DIR/fastcgi_temp" \
    --http-uwsgi-temp-path="$CACHE_DIR/uwsgi_temp" \
    --http-scgi-temp-path="$CACHE_DIR/scgi_temp" \
    --with-http_ssl_module \
    --with-http_realip_module \
    --with-http_stub_status_module \
    --with-http_gzip_static_module \
    --with-http_v2_module \
    --add-module="$NGX_LUA_DIR" \
    --with-cc-opt="-O2 -Wno-error=deprecated-declarations -Wno-deprecated-declarations ${CC_OPT_EXTRA}" \
    --with-ld-opt="-L$LUAJIT_PREFIX/lib -Wl,-rpath,$LUAJIT_PREFIX/lib ${LD_OPT_EXTRA}"

say "编译并安装"
make -j"$JOBS"
make install

say "校验版本"
"$NGINX_SBIN" -V 2>&1 | head -3 || true

cat <<EOF

构建完成：
  nginx:    $NGINX_SBIN
  Tengine:  $TENGINE_VERSION
  ngx_lua:  $NGX_LUA_VERSION（不是 2.3.3 自带的 0.10.14）
  lualib:   $LUALIB_DIR

nginx.conf 的 http 段需要包含（否则 ngx_lua 0.10.20 会因缺少 resty.core 起不来）：
  lua_package_path "/etc/nginx/conf/waf/?.lua;$LUALIB_DIR/?.lua;;";

然后部署 WAF 并验证：
  /path/to/deploy/install.sh
  nginx -t && nginx -s reload
  curl -s http://127.0.0.1/waf-status | grep -q '"degraded":0'

如果 /waf-status 出现 degraded=1、规则数为 0，说明仍在用 0.10.14 或
lua_package_path 没指向 lualib，请看 error.log 里的 "rule rejected"。
EOF
