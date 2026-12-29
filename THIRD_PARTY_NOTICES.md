# 来源与第三方许可

## ngx_lua_waf

INROWAF 基于 [loveshell/ngx_lua_waf](https://github.com/loveshell/ngx_lua_waf) 的 Lua WAF 代码与过滤规则发展而来。上游版权声明为 `Copyright (c) 2013- loveshell`，采用 [MIT 许可](https://github.com/loveshell/ngx_lua_waf#copyright)。完整许可见 [LICENSE](LICENSE)。

本项目独立维护，调整了检测流程、规则管理、运行状态与日志处理，并增加了管理控制台和自动回归测试。未能确定最初引入的具体上游提交。

## 随源码分发的 OpenResty 模块

以下两个文件按各自的 BSD 两条款许可分发。保留以下原始版权声明、许可条件和免责声明。

### lua-resty-redis v0.30

[本地文件](waf/redis.lua) · [上游源码](https://github.com/openresty/lua-resty-redis/blob/v0.30/lib/resty/redis.lua) · [许可出处](https://github.com/openresty/lua-resty-redis/blob/v0.30/README.markdown#L746-L761)

```text
Copyright (C) 2012-2017, by Yichun Zhang (agentzh) <agentzh@gmail.com>, OpenResty Inc.

All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### lua-resty-upload v0.11

[本地文件](waf/upload.lua) · [上游源码](https://github.com/openresty/lua-resty-upload/blob/v0.11/lib/resty/upload.lua) · [许可出处](https://github.com/openresty/lua-resty-upload/blob/v0.11/README.markdown#L184-L199)

```text
Copyright (C) 2012-2017, by Yichun "agentzh" Zhang (章亦春) <agentzh@gmail.com>, OpenResty Inc.

All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## 外部依赖

构建、部署和测试时另行获取的 Tengine、OpenResty、LuaJIT、系统软件包和 npm 依赖等各自保留原许可。分发包含这些组件的镜像或二进制包时，请根据实际包含的版本核对并随附所需的许可、声明及其他材料。
