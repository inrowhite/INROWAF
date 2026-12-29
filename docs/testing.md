# INROWAF 回归测试

以下命令在仓库根目录执行。请使用干净的源码副本和非特权账户，避免将部署中的规则、认证文件或业务数据带入测试。

## 离线逻辑与浏览器

准备 Node.js 20+、npm 和 Google Chrome。安装依赖需要访问 npm 源。浏览器回归由 Playwright 启动本机 Chrome，页面和接口均使用本地测试数据。

```sh
npm ci --prefix tests --ignore-scripts --no-fund --no-audit
node tests/run.js
node --test tests/admin-ui.test.js
node tests/admin-browser.js
```

设置 `WAF_SCREENSHOT_DIR` 可保存截图。建议放在被忽略的 `build/` 下。浏览器模拟只验证界面与交互，服务端认证和写入由集成回归覆盖。

## 运行引擎与 Redis

在 Linux 上准备 Python 3.10+、OpenSSL 命令行、带 LuaJIT 的 OpenResty、`redis-server` 和 `redis-cli`。脚本需要可写的临时目录、回环端口和本机 Unix 套接字。以下示例使用 OpenResty 的常见安装路径。

```sh
export NGINX_BIN=/usr/local/openresty/nginx/sbin/nginx
export WAF_LUALIB=/usr/local/openresty/lualib
export PYTHONDONTWRITEBYTECODE=1
mkdir -p build
WAF_TEST_LOCK="$PWD/build/waf-ci.lock" /usr/local/openresty/luajit/bin/luajit tests/run.lua
sh tests/ci-run.sh
python3 tests/redis_ci.py
```

- [ci-run.sh](../tests/ci-run.sh) 检查配置，运行 Python 单元测试、HTTP 集成测试、模式切换、故障恢复和 PCRE 对照检查。
- [ci_engine.py](../tests/ci_engine.py) 在临时目录生成凭据并启动回环实例，自动启用管理写入及上传测试。完整集成回归出现跳过项也会失败。请通过启动器运行，避免将底层测试脚本指向现有站点。
- [redis_ci.py](../tests/redis_ci.py) 创建独立 Redis 和 WAF 实例，验证同步、过期、异常和恢复，无需提供外部 Redis 地址或密码。

[GitHub Actions](../.github/workflows/ci.yml) 将离线检查和运行引擎检查分开执行。工作流使用只读仓库权限，在 Ubuntu 上运行，第二项任务使用容器。无需在仓库中配置生产密钥。

### 重载回归如何判断生效

[模式回归](../tests/mode_ci.py) 在单 worker 临时实例中检查规则降级、开关、日志、拦截统计与故障恢复。重载时新旧进程可能短暂并存。只有在旧 worker 进入退出阶段，且另一 PID 返回全部预期状态后，才开始核对业务行为。日志中的“提前读到新状态”表示测试曾在旧进程退出之前观察到新状态。

每种模式的业务样本只发送一次，同时校验处理进程与 HTTP 状态码。超时、错误进程、错误响应、拦截计数或日志增量不符均导致失败。进程响应头和退出标记仅存在于测试配置中。

<a id="benchmark"></a>

## 开启 INROWAF 的性能开销

### 第二轮同机对照

2026 年 12 月 29 日，在同一台 Ubuntu 24.04 运行器上重测本轮起点 [b7ee46c](https://github.com/inrowhite/INROWAF/tree/b7ee46c772a14fc9fdf8563684bb0581745b55ab) 和优化版 [def98be](https://github.com/inrowhite/INROWAF/tree/def98be1a6b3a5293ebe532d940c155f0825c719)。下表的吞吐和延迟均在启用 INROWAF 时测得，箭头从基线指向优化版。以下两张表为首测。表中吞吐为请求/秒，P50、P95、P99 为毫秒，各指标取六轮中位数。每版的损耗均以该版本配套的未加载 WAF 对照为分母。

[第二轮完整报告及六轮范围](benchmarks/round2.md) · [压测运行记录](https://github.com/inrowhite/INROWAF/actions/runs/52463795247) · [代码回归](https://github.com/inrowhite/INROWAF/actions/runs/52463785251)

#### 历史四场景

| 请求 | 吞吐 | P50 | P95 | P99 | 吞吐变化 | 吞吐损耗 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 普通 GET | 27,120 → 31,207 | 0.602 → 0.516 | 0.665 → 0.561 | 0.711 → 0.587 | +15.1% | 75.7% → 72.1% |
| GET，5 个参数 | 25,330 → 30,646 | 0.642 → 0.528 | 0.712 → 0.587 | 0.758 → 0.616 | +21.0% | 76.8% → 72.0% |
| 4 KiB JSON POST | 13,032 → 14,448 | 1.220 → 1.101 | 1.395 → 1.251 | 1.515 → 1.334 | +10.9% | 64.8% → 62.5% |
| 4 KiB Cookie | 17,214 → 19,358 | 0.923 → 0.824 | 1.041 → 0.966 | 1.110 → 1.001 | +12.5% | 71.5% → 67.6% |

[基线原始数据](benchmarks/def98be-baseline.json) · [新版原始数据](benchmarks/def98be.json)

#### 补充场景

| 请求 | 吞吐 | P50 | P95 | P99 | 吞吐变化 | 吞吐损耗 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 多语言 JSON | 6,787 → 6,780 | 2.339 → 2.333 | 2.725 → 2.597 | 3.029 → 2.717 | -0.1% | 81.8% → 80.8% |
| 复杂 Cookie | 10,582 → 10,320 | 1.507 → 1.538 | 1.694 → 1.685 | 1.770 → 1.764 | -2.5% | 85.8% → 84.6% |
| 含候选词的正文 | 5,920 → 5,450 | 2.704 → 2.916 | 2.948 → 3.131 | 3.111 → 3.258 | -7.9% | 84.2% → 84.5% |
| 混合请求 | 9,781 → 9,631 | 1.617 → 1.661 | 2.026 → 1.993 | 2.266 → 2.136 | -1.5% | 82.0% → 80.5% |

[补充基线原始数据](benchmarks/def98be-extra-baseline.json) · [补充新版原始数据](benchmarks/def98be-extra.json)

混合组在每条连接轮换普通 GET、附带 5 个参数和 4 个被检请求头的 GET、多语言 JSON、复杂 Cookie、含候选词的正常英文正文，每种占 20%。实际业务的请求比例和内容会影响结果。

两次独立运行中，历史四场景启用组的新版吞吐均高于基线，六轮取值范围均未重叠。普通 GET 吞吐分别提高 15.1% 和 26.9%，P95 分别缩短 15.7% 和 21.7%。两次运行使用不同 CPU，增幅只在各自运行器内计算。

补充负载的吞吐变化方向不一致。首测混合请求下降 1.5%，含候选词正文下降 7.9% 且 P95 增加 6.2%。同期四个补充场景未加载 WAF 的吞吐也下降了 5.3% 至 9.8%。复测时这四个对照的变化均小于 1%，混合请求和含候选词正文的吞吐分别提高 9.9% 和 4.6%。这些数据无法确定首测退化中有多少来自代码，也不足以承诺混合业务一定提速。

[独立复测](https://github.com/inrowhite/INROWAF/actions/runs/52465003133) 重新运行相同的两版代码。下表对比两次运行中各自的吞吐变化和 P95 变化，未跨运行器计算提升。

| 请求 | 首测启用 | 首测未加载 | 首测启用 P95 | 复测启用 | 复测未加载 | 复测启用 P95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 普通 GET | +15.1% | +0.2% | -15.7% | +26.9% | +0.0% | -21.7% |
| GET，5 个参数 | +21.0% | +0.2% | -17.7% | +38.9% | -0.2% | -27.1% |
| 4 KiB JSON POST | +10.9% | +4.1% | -10.3% | +12.0% | +0.2% | -13.2% |
| 4 KiB Cookie | +12.5% | -1.1% | -7.2% | +16.0% | -0.9% | -15.0% |
| 多语言 JSON | -0.1% | -5.3% | -4.7% | +11.3% | -0.5% | -12.8% |
| 复杂 Cookie | -2.5% | -9.8% | -0.5% | +7.8% | -0.4% | -8.9% |
| 含候选词的正文 | -7.9% | -6.2% | +6.2% | +4.6% | -0.2% | -5.7% |
| 混合请求 | -1.5% | -8.9% | -1.6% | +9.9% | -0.8% | -8.5% |

[复测的分位数、波动范围与四份原始数据](benchmarks/round2.md#独立同机复测)

#### 代码改动与验证

- [请求入口](../waf/lib/core.lua) 复用原始 URI，按需读取各字段和站点名。仅配置例外时记录匹配所需的规范化路径。内部临时表 `ngx.ctx.waf_req` 已移除，仓库内没有其他模块依赖它。
- [正文](../waf/lib/body.lua) 和请求字段始终先检查原文。仅在解码链必为空时省去临时数组。普通字段检查百分号，查询串和表单还处理加号，仍保留八轮解码上限。
- [IPv4](../waf/lib/ip.lua) 按字节读取四个十进制分段，保持旧版段长及合成值边界。[统计](../waf/lib/stats.lua) 只复用当前时间桶的键，CC 独立复用 URL 和 IP 两个窗口的键后缀。名单查询、滑动窗口中的实时自增和上一窗口读取保持逐次执行。
- [短字段预筛](../waf/lib/rules.lua) 仅用于已按完整原文核对的 UA 规则和至少 16 条已核对规则组成的参数或 Cookie 组。对不足 256 字节的输入，逐字节核对所有匹配分支所必需的片段。候选片段、NUL、非 ASCII、未收录规则和异常均走完整匹配，预筛异常仍计数。长字段沿用上轮逻辑。没有缓存请求判定。
- [真实 PCRE 差分](../tests/rule-parity.lua) 覆盖内置规则、大小写、空白、边界、自定义规则、例外和归因。离线新增 [IPv4 差分](../tests/perf-ip-regression.lua)、[请求顺序与时间窗口](../tests/perf-request-regression.lua) 和 [短筛回退](../tests/perf-match-regression.lua)。修改规则后应重新证明必要条件，无法确认的规则继续完整匹配。

#### 第二轮复现

在 [INROWAF benchmark](https://github.com/inrowhite/INROWAF/actions/workflows/benchmark.yml) 中选择 **Run workflow** 并只勾选 **Compare with b7ee46c and run the supplemental workloads**。该选项固定检出 `b7ee46c772a14fc9fdf8563684bb0581745b55ab`，先验证历史负载文件一致，再对比所选分支。两个基线选项互斥。若要复现已归档的两个确切版本，请使用[固定提交的本地命令](benchmarks/round2.md#在-linux-上复现)。

## 第一轮历史记录

以下结果来自 2026 年 12 月 29 日的同机测试。第一张表比较新版与未加载 WAF 的 OpenResty，第二张表比较优化前后两个版本。

[GitHub Actions 实测记录](https://github.com/inrowhite/INROWAF/actions/runs/52459765019) · [测试版本 f0f6ffb](https://github.com/inrowhite/INROWAF/tree/f0f6ffb9960772e53c63507e1b6f9f3afbe3c1ff) · [六轮原始数据](benchmarks/f0f6ffb.json)

### 新版与未加载 WAF 的对照

吞吐单位为请求/秒，延迟单位为毫秒。每行取六轮的中位数，范围列给出六轮吞吐的最小值和最大值。P95 表示每轮有 95% 的请求在该时长内完成。

| 正常请求 | INROWAF | 吞吐 | 吞吐范围 | P50 | P95 | P99 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 普通 GET | 未加载 | 72,076 | 67,000–74,809 | 0.233 | 0.264 | 0.280 |
| 普通 GET | 启用 | 18,471 | 17,187–19,433 | 0.892 | 1.089 | 1.134 |
| GET，5 个参数 | 未加载 | 70,981 | 67,325–73,866 | 0.237 | 0.268 | 0.282 |
| GET，5 个参数 | 启用 | 17,404 | 16,143–19,149 | 0.909 | 1.156 | 1.214 |
| 4 KiB JSON POST | 未加载 | 28,599 | 26,224–29,868 | 0.535 | 0.774 | 0.785 |
| 4 KiB JSON POST | 启用 | 8,106 | 7,818–8,268 | 2.076 | 2.248 | 2.337 |
| 4 KiB Cookie | 未加载 | 41,536 | 37,976–43,208 | 0.424 | 0.488 | 0.504 |
| 4 KiB Cookie | 启用 | 11,614 | 10,956–12,067 | 1.434 | 1.615 | 1.695 |

计算时先分别取两组各指标的中位数，再用未舍入的值计算差异。吞吐下降比例为 `(1 − 启用后吞吐 / 未加载时吞吐) × 100%`，P95 增量为 `启用后 P95 − 未加载时 P95`。客户端用单调时钟从发送请求计时到读完响应，每轮按最近秩法计算分位数。

### 同机对比优化前后

下表仅比较**启用 INROWAF** 的结果。吞吐单位为请求/秒，P95 单位为毫秒。同一个 GitHub Actions 任务先对旧版、再对新版各执行六轮，并在启动前逐字节核对压测脚本、客户端、测试配置和样本。每个版本均与未加载 WAF 的实例交替运行，最后一列给出各自相对该对照组的吞吐下降比例。

[同机运行记录](https://github.com/inrowhite/INROWAF/actions/runs/52459765019) · [原版 05c1df6 数据](benchmarks/f0f6ffb-baseline.json) · [新版 f0f6ffb 数据](benchmarks/f0f6ffb.json) · [代码改动](https://github.com/inrowhite/INROWAF/compare/05c1df64b201ce8229966368bad27884ae76d3b5...f0f6ffb9960772e53c63507e1b6f9f3afbe3c1ff)

| 请求 | 优化前吞吐 | 优化后吞吐 | 变化 | 优化前 P95 | 优化后 P95 | 吞吐下降比例（前 → 后） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 普通 GET | 17,842 | 18,471 | +3.5% | 1.132 | 1.089 | 75.4% → 74.4% |
| GET，5 个参数 | 16,279 | 17,404 | +6.9% | 1.207 | 1.156 | 76.8% → 75.5% |
| 4 KiB JSON POST | 1,856 | 8,106 | +336.8% | 8.888 | 2.248 | 93.4% → 71.7% |
| 4 KiB Cookie | 4,554 | 11,614 | +155.0% | 3.708 | 1.615 | 88.9% → 72.0% |

4 KiB JSON POST 和 Cookie 的吞吐分别达到原来的 4.37 倍和 2.55 倍，P95 分别下降 74.7% 和 56.5%。两类 GET 的吞吐中位数提高 3.5% 和 6.9%，但两版各自六轮的取值范围有重叠，小幅差异仍可能受运行器波动影响。四种负载下，前后两次未加载 WAF 的吞吐中位数变化都在 1.5% 以内。

为什么重新测量旧版？[最初的压测](https://github.com/inrowhite/INROWAF/actions/runs/52456829402) 使用 AMD EPYC 7763，[优化后的首次压测](https://github.com/inrowhite/INROWAF/actions/runs/52459316408) 使用 Intel Xeon Platinum 8573C。即使未加载 WAF，普通 GET 的吞吐中位数也从 41,771 变成了 80,147 请求/秒。保留[最初数据](benchmarks/05c1df6.json)和[首次复测数据](benchmarks/9b796a1.json)供核对，上表只使用同机结果。

### 改动和适用范围

- **请求上下文**　[检测入口](../waf/lib/core.lua) 在单次请求内传递已有上下文，减少重复读取。名单、频率限制、命中顺序和日志处理保持原有逻辑。
- **正文处理**　[JSON 解码器](../waf/lib/json.lua) 按连续片段读取字符串，减少逐字节分配。[正文检查](../waf/lib/body.lua) 加快深度预检和表单分隔符计数，仍依次检查原文、解码变体、JSON 键和值。
- **长字段**　[规则匹配](../waf/lib/rules.lua) 对至少 256 字节的参数及 Cookie 规则输入先检查必要条件，正文和部分请求头复用参数规则。仅当每条规则原文都在已核对的表内，且能排除所有匹配时，才省去合并正则扫描。预筛异常会计数并回到完整匹配。对含 NUL、非 ASCII 字节的字段以及含未收录规则的规则组，继续使用完整正则。
- **回归**　[真实 PCRE 对照](../tests/rule-parity.lua) 在 [隔离实例](../tests/rule_parity.py) 中，针对每条内置参数和 Cookie 规则检查开启与关闭预筛后的判定、归因和例外。修改规则时应同步添加对照样本。无法证明必要条件的表达式应保留完整匹配。

长字段样本使用重复的 ASCII 字符，容易排除不可能命中的规则。真实 JSON 的键值分布、字符集和转义密度都会影响收益。含有候选片段的正常文本仍需运行完整正则，可能因多做一轮预筛而变慢。

### 测试条件

- **环境**　GitHub Actions 的同一台 Ubuntu 24.04 运行器，AMD EPYC 9V74 80-Core Processor，4 个逻辑 CPU。容器内使用 OpenResty 1.25.3.2 Alpine。单个 Nginx worker 绑定一个逻辑 CPU，Go 1.26.11 客户端使用其余逻辑 CPU。
- **对照组**　从临时配置移除 WAF 初始化、工作进程回调、访问阶段入口、共享字典和监控路由。两组使用同一个 OpenResty 二进制文件、相同的访问日志和响应处理逻辑，读取请求体后返回 HTTP 200 和 `ok` 加换行。
- **启用组**　加载仓库自带的检测规则，启用拦截、统计、日志和 CC 计数。为避免单个回环地址在压测期间被限速，压测实例的 `urlCCrate` 和 `ipCCrate` 均设为 `1000000/60`。本地封禁名单初始为空，自动封禁阈值沿用测试实例的 `1000/60`，未连接 Redis。生产配置保持不变。
- **负载**　16 条 HTTP/1.1 长连接，每条连接等到收到完整响应再发送下一次请求。四个场景都访问 `/echo`，分别为无参数 GET、带 5 个查询参数的 GET、含单个字符串字段的 4,096 字节 JSON POST 和带 4,096 字节 Cookie 请求头值的 GET。两个长字段都使用重复的 ASCII 字符。
- **顺序**　每轮在同一台机器上依次启动两个全新实例，交替改变哪一组先跑，轮换四种负载的起始顺序。每轮每组每个场景预热 2,000 次，再计时 40,000 次。每个版本共六轮，计时 1,920,000 次，另有 96,000 次预热。
- **有效性检查**　每个实例计时前都发送同一个回归拦截样本，要求对照组返回 200、启用组返回 403。预热及计时请求逐个检查 HTTP 200 和完整正文。检测降级、引擎或正则错误、worker 变化、WAF 请求计数不符或意外拦截都会让任务失败。

这里的延迟是 16 条连接并发时的端到端耗时，包含排队和客户端处理时间。测试使用容器内回环网络和极简响应，没有 TLS、上游应用或数据库耗时。共享运行器的负载、请求内容和并发都会影响结果。评估生产容量时，请在目标硬件上用脱敏后的代表性流量重新测量。

### 如何复现

在仓库的 [INROWAF benchmark](https://github.com/inrowhite/INROWAF/actions/workflows/benchmark.yml) 页面选择 **Run workflow**，选定分支。默认仅测当前版本。勾选 **Also run the original 05c1df6 baseline on this runner** 可在同一台运行器上先测固定基线，再测当前版本。若两版负载脚本或测试配置不一致，同机对照会停止。任务摘要展示每组结果，日志中保留各轮 JSON 数据。压测按需运行，常规推送和拉取请求仍执行原有回归。[GitHub 手动运行工作流说明](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)

也可以在安装了 Docker、Go 1.18+ 和 Python 3.10+ 的 Linux 主机上，从干净的仓库根目录执行以下命令。

```sh
sh tests/bench-linux.sh
python3 -B tests/bench_compare.py --summary build/benchmark.json
```

[运行脚本](../tests/bench-linux.sh) 构建仅使用标准库的 [Go 客户端](../tests/bench_client.go) 和固定 OpenResty 镜像摘要的测试容器。构建需要下载依赖。测量阶段禁用容器外部网络，源码目录以只读方式挂载，容器以非特权用户运行。[对照脚本](../tests/bench_compare.py) 仅访问临时回环实例。若要核验本次发布的汇总表，可以直接执行以下命令。

```sh
python3 -B tests/bench_compare.py --summary docs/benchmarks/f0f6ffb-baseline.json
python3 -B tests/bench_compare.py --summary docs/benchmarks/f0f6ffb.json
```

## 本地性能检查

在与引擎回归相同的环境执行。可选安装 `psutil` 以补充进程资源统计。

```sh
python3 tests/bench_local.py --with-list-update --output build/bench.json
python3 tests/bench_local.py --long-fields --output build/long-fields.json
```

第一组包含普通回环请求、看板访问和名单更新，第二组测量长字段。对比版本时可以用 `--baseline` 指向包含 `waf/` 的独立基线目录。保持运行环境与并发一致，先核对响应和回归结果，再比较多轮延迟与吞吐。单机数据不能直接用于生产容量规划。
