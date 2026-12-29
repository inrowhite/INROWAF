# deploy/Dockerfile —— 多阶段构建：Tengine 2.3.3 + ngx_lua 0.10.20 + lua-resty-core + WAF
#
#   docker build -f deploy/Dockerfile -t ngx-lua-waf .
#   docker run --rm -p 127.0.0.1:8080:80 ngx-lua-waf
#
# 说明：Tengine 2.3.3 自带的 ngx_lua 0.10.14 不支持 init_by_lua 里使用 ngx.re，
# 会导致本项目的规则全部被剔除；这里显式换成 OpenResty 1.19.9.1 bundle 里的
# ngx_lua 0.10.20 + lua-resty-core 0.1.22（仍兼容 nginx 1.18 内核）。

ARG UBUNTU=22.04

FROM ubuntu:${UBUNTU} AS build

ARG TENGINE_VERSION=2.3.3
ARG OPENRESTY_VERSION=1.19.9.1
ARG NGX_LUA_VERSION=0.10.20
ARG RESTY_CORE_VERSION=0.1.22
ARG RESTY_LRU_VERSION=0.11

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl libpcre3-dev zlib1g-dev libssl-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src

RUN curl -fsSL "https://tengine.taobao.org/download/tengine-${TENGINE_VERSION}.tar.gz" | tar xz \
 && mv "tengine-${TENGINE_VERSION}" tengine

RUN curl -fsSL "https://openresty.org/download/openresty-${OPENRESTY_VERSION}.tar.gz" | tar xz

RUN LUAJIT_SRC=$(find "/src/openresty-${OPENRESTY_VERSION}/bundle" -maxdepth 1 -type d -name 'LuaJIT-*' | head -1) \
 && make -C "$LUAJIT_SRC" -j"$(nproc)" \
 && make -C "$LUAJIT_SRC" install PREFIX=/usr/local/luajit

RUN mkdir -p /etc/nginx/lualib/resty \
 && cp -r "/src/openresty-${OPENRESTY_VERSION}/bundle/lua-resty-core-${RESTY_CORE_VERSION}/lib/resty/." /etc/nginx/lualib/resty/ \
 && cp -r "/src/openresty-${OPENRESTY_VERSION}/bundle/lua-resty-lrucache-${RESTY_LRU_VERSION}/lib/resty/." /etc/nginx/lualib/resty/

WORKDIR /src/tengine
RUN LUAJIT_INC=/usr/local/luajit/include/luajit-2.1 \
    LUAJIT_LIB=/usr/local/luajit/lib \
    ./configure \
      --prefix=/usr/local/tengine \
      --conf-path=/etc/nginx/nginx.conf \
      --sbin-path=/usr/sbin/nginx \
      --pid-path=/run/nginx.pid \
      --error-log-path=/var/log/nginx/error.log \
      --http-log-path=/var/log/nginx/access.log \
      --http-client-body-temp-path=/var/cache/nginx/client_temp \
      --http-proxy-temp-path=/var/cache/nginx/proxy_temp \
      --http-fastcgi-temp-path=/var/cache/nginx/fastcgi_temp \
      --http-uwsgi-temp-path=/var/cache/nginx/uwsgi_temp \
      --http-scgi-temp-path=/var/cache/nginx/scgi_temp \
      --with-http_ssl_module --with-http_realip_module --with-http_stub_status_module \
      --with-http_gzip_static_module --with-http_v2_module \
      --add-module="/src/openresty-${OPENRESTY_VERSION}/bundle/ngx_lua-${NGX_LUA_VERSION}" \
      --with-cc-opt="-O2 -Wno-error=deprecated-declarations -Wno-deprecated-declarations" \
      --with-ld-opt="-L/usr/local/luajit/lib -Wl,-rpath,/usr/local/luajit/lib" \
 && make -j"$(nproc)" \
 && make install


FROM ubuntu:${UBUNTU}

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl libpcre3 zlib1g libssl3 apache2-utils tzdata passwd \
 && rm -rf /var/lib/apt/lists/*

COPY --from=build /usr/local/tengine /usr/local/tengine
COPY --from=build /usr/local/luajit /usr/local/luajit
COPY --from=build /etc/nginx/lualib /etc/nginx/lualib
COPY --from=build /etc/nginx/mime.types /etc/nginx/mime.types
COPY --from=build /usr/sbin/nginx /usr/sbin/nginx

RUN groupadd --system nginx \
 && useradd --system --gid nginx --home-dir /nonexistent --shell /usr/sbin/nologin nginx

RUN mkdir -p /etc/nginx/conf/waf /var/log/nginx/waf /export/share/upload /var/cache/nginx \
 && chmod 750 /var/log/nginx/waf /export/share/upload

COPY waf /etc/nginx/conf/waf
COPY LICENSE THIRD_PARTY_NOTICES.md /etc/nginx/conf/waf/
COPY nginx.conf /etc/nginx/nginx.conf

COPY deploy/docker-entrypoint.sh /docker-entrypoint.sh
RUN touch /etc/nginx/conf/waf/wafconf/ipblacklist \
 && chmod +x /docker-entrypoint.sh \
 && chown -R nginx:nginx /var/log/nginx/waf /export/share/upload /etc/nginx/conf/waf/wafconf

EXPOSE 80

ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["nginx", "-g", "daemon off;"]
