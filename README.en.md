<p align="center">
  <img src="waf/admin/INROWAF.svg" width="82" height="82" alt="">
</p>
<h1 align="center">INROWAF</h1>
<p align="center">A Lua web application firewall for Nginx and OpenResty with a built-in dashboard.</p>
<p align="center">
  <a href="LICENSE"><img src="docs/assets/license.svg" alt="License MIT"></a>
  <a href="docs/deployment.md"><img src="docs/assets/openresty.svg" alt="Server OpenResty"></a>
  <a href="waf/"><img src="docs/assets/lua.svg" alt="Lua LuaJIT"></a>
  <a href=".github/workflows/ci.yml"><img src="docs/assets/workflow.svg" alt="CI GitHub Actions"></a>
</p>
<p align="center"><a href="README.md">简体中文</a> · <strong>English</strong></p>

<picture>
  <source media="(max-width: 540px) and (prefers-color-scheme: dark)" srcset="docs/assets/dashboard-mobile-dark.png">
  <source media="(max-width: 540px)" srcset="docs/assets/dashboard-mobile.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/dashboard-dark.png">
  <img alt="INROWAF dashboard with traffic trends, blocks and rule hits from synthetic data" src="docs/assets/dashboard-light.png" width="100%">
</picture>

<p align="center">
  <a href="docs/assets/dashboard-light.png">Light dashboard</a> ·
  <a href="docs/assets/dashboard-dark.png">Dark dashboard</a> ·
  <a href="docs/assets/rules.png">Rule simulator</a> ·
  <a href="docs/assets/dashboard-mobile.png">Mobile view</a>
</p>

The console is in Simplified Chinese. Screenshots come from offline browser tests with synthetic traffic and example IP lists.

## What you can do

INROWAF checks requests inside Nginx workers. Rule matching, rate limiting and IP lookups run locally. A single instance can use local lists. Multiple instances can periodically pull blocklist entries from the same Redis set.

| Feature | Behavior |
| --- | --- |
| Request inspection | Check URLs, query parameters, user agents, cookies and selected headers. Inspect forms, JSON (including `+json`), multipart fields and text. Limit field counts and JSON nesting depth. |
| Rate limiting | Track requests from each IP to one URL and across all URLs. The defaults are 100 and 500 requests per 60 seconds respectively. Each limit is configurable. |
| IP lists and temporary bans | Match IPv4 and IPv6 addresses, CIDR networks and IPv4 ranges. By default, more than 10 counted attacks in 60 seconds trigger a 20-second ban. Repeated bans in the same one-hour window double in length up to one hour. |
| False positive handling | Scope an exception to a rule ID, a request field and an exact path or path prefix. |
| Monitoring | Review traffic trends, block rates and frequent rule matches. Export metrics for degraded rule sets, regex errors, dropped logs and failed Redis syncs to Prometheus. |
| Internal failures | Detection failures default to fail-open. For sensitive routes, set `$waf_failure_mode` to `closed` in a `server` or `location` block to return HTTP 500 on an internal failure. |

### Investigate a false positive

Suppose a rule blocks a legitimate search query. Find the match in the attack log and use the [rule simulator](docs/assets/rules.png) to check a sanitized field value and identify the rule. Scope the exception to that rule ID, the `args` field and the exact search path. Other rules and paths remain protected.

The simulator checks only the selected field. After saving, validate the configuration, reload Nginx and wait for the previous workers to exit. Replay complete requests to verify that the search succeeds and that other routes still block the expected cases. See the [operations guide](docs/operations.md).

## Performance overhead

**The default Lua prefilter requires no C build.** This update moves the Prometheus handler to [metrics.lua](waf/metrics.lua) and optimizes short URL checks and escaped JSON strings. When upgrading, update the [Nginx configuration](docs/deployment.md#升级与回滚) alongside the Lua files.

Both columns below run the same version with full protection. Enabling the experimental native prefilter increased mixed throughput by 4.97% and throughput for text with rule keywords by 16.49%. Multilingual JSON p99 latency rose 5.48%. Test your workload before enabling it.

| Allowed request | Default RPS | Native RPS | Change | Default loss | Native loss |
|---|---:|---:|---:|---:|---:|
| Plain GET | 54,152 | 54,556 | +0.75% | 31.05% | 30.05% |
| GET with 5 parameters | 50,178 | 51,893 | +3.42% | 35.29% | 32.82% |
| 4 KiB JSON | 17,822 | 19,344 | +8.54% | 44.31% | 38.60% |
| 4 KiB Cookie | 24,461 | 26,908 | +10.01% | 51.51% | 45.62% |
| Multilingual JSON | 13,724 | 13,880 | +1.13% | 56.23% | 55.56% |
| Complex Cookie | 21,298 | 22,575 | +6.00% | 64.28% | 61.82% |
| Text with rule keywords | 17,842 | 20,785 | +16.49% | 43.83% | 33.88% |
| Mixed traffic | 22,271 | 23,378 | +4.97% | 51.20% | 49.30% |

Six-round medians on Linux loopback with OpenResty 1.25.3.2, one worker and 16 persistent connections. Each loss uses its own control with INROWAF unloaded. The test raised CC thresholds and excluded TLS and upstream work. All eight workloads exceeded the 10% loss target.

In a separate same-runner comparison against [3fae2dd](https://github.com/inrowhite/INROWAF/commit/3fae2dd76741566c4dc5675df55a65dc5d1e7ba3), this version with native prefiltering improved plain GET, 4 KiB JSON and mixed throughput by **67.87%, 22.35% and 52.04%**. Those gains include all code and configuration changes. [Results and limitations](docs/benchmarks/round3.md) · [Enable or roll back](docs/deployment.md#native-scan)

## Quick start

### Run the offline checks

From the project root, use Node.js 20+ and npm to install the test dependencies and run the rule and console checks. These tests require no running web server or credentials.

```sh
npm ci --prefix tests --ignore-scripts --no-fund --no-audit
node tests/run.js
node --test tests/admin-ui.test.js
```

With Google Chrome installed, run `node tests/admin-browser.js` to check six pages at four viewport widths. The [test guide](docs/testing.md) covers real HTTP requests, authenticated changes and Redis synchronization using disposable local instances.

### Connect a test site

1. Prepare OpenResty or a compatible Nginx build with Lua support. Set up working directories and administrator credentials using the [deployment guide](docs/deployment.md). Merge the WAF directives from [nginx.conf](nginx.conf) into your test site. Check that each application route reaches the access phase.
2. Review [config.lua](waf/config.lua) and the [rule files](waf/wafconf/). Detection and blocking are enabled by default. Internal detection failures default to fail-open. To check for false positives first, set `Redirect=off` for the core detection path.
3. Run `nginx -t` and `python3 deploy/check-config.py`. After startup, check readiness and rule counts at `/waf-status`, open `/waf-admin/` locally and inspect `/waf-metrics`.

> **Check access controls before deployment.** The sample listens on HTTP port 80. Management and monitoring endpoints accept only IPv4 loopback connections. Restrict these paths at any upstream proxy. Use a controlled tunnel or a separate HTTPS endpoint for remote administration. The default inspection limit for ordinary request bodies is 256 KiB. The upload example enforces separate restrictions and `/myfiles/` permits anonymous downloads. Remove both routes if unused.

## Guides and contributions

The detailed guides are in Simplified Chinese. The diagrams and shell commands follow the project layout.

- [Architecture and request flow](docs/architecture.md) covers worker responsibilities, list precedence and the order of checks.
- [Operations](docs/operations.md) covers trusted proxies, rule updates, list synchronization, logging and recovery.
- [Testing and benchmarks](docs/testing.md) covers the overhead comparison, dashboard traffic, list updates and long request fields.
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

Please report potential security issues privately. Do not include live requests, credentials or production logs in public issues.

## Origins and licensing

INROWAF grew from the code and filtering rules of [loveshell/ngx_lua_waf](https://github.com/loveshell/ngx_lua_waf). Thanks to loveshell and the upstream contributors. INROWAF is independently maintained. Subsequent work includes modular request inspection, rule exceptions, list synchronization, configurable failure handling, a management console and automated regression tests.

The upstream code, filtering rules and project additions are available under the [MIT License](LICENSE). The bundled `lua-resty-redis` and `lua-resty-upload` modules retain their respective BSD 2-Clause licenses. See [third-party notices](THIRD_PARTY_NOTICES.md).
