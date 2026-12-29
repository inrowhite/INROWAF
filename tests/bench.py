#!/usr/bin/env python3
"""对运行中的 ngx-lua-waf 实例做吞吐与延迟对照压测。

    WAF_URL=http://127.0.0.1:80 python3 tests/bench.py
    WAF_URL=... CONC=50 NUM=5000 python3 tests/bench.py

只用标准库。脚本本身不修改服务端配置，因此"WAF 开启 / 关闭"两组需要
由外部把 config.lua 的 WafEnable 切换后各跑一次，再对照结果。

压测请求必须使用浏览器 User-Agent：wafconf/user-agent 会拦截常见压测与
扫描工具的特征 UA（ab 默认发 ApacheBench/2.3，会被直接 403，测到的是拦截
路径而不是检测路径）。同理压测前应临时关闭 CCDeny 或调高 urlCCrate /
ipCCrate，否则压测流量会先被 CC 限速挡下。
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import http.client
import os
import time
import urllib.parse

BASE = os.environ.get("WAF_URL", "http://127.0.0.1").rstrip("/")
CONC = int(os.environ.get("CONC", "50"))
NUM = int(os.environ.get("NUM", "5000"))
TIMEOUT = float(os.environ.get("REQ_TIMEOUT", "10"))

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

LONG_Q = "&".join("p%d=%d" % (i, i) for i in range(80))
BIG_COOKIE = "sid=" + "a" * 4000
BODY_4K = b"a" * 4096

# name, method, path, headers, body, 期望状态码
SCENARIOS = [
    ("静态首页放行",       "GET",  "/",               {}, None, (200,)),
    ("POST 4KB 正文",      "POST", "/",               {"Content-Type": "text/plain"}, BODY_4K, (200, 405)),
    ("命中规则被拦截",     "GET",  "/?x=alert(1)",    {}, None, (403,)),
    ("长查询串 80 参数",   "GET",  "/?" + LONG_Q,     {}, None, (200,)),
    ("4KB Cookie",         "GET",  "/",               {"Cookie": BIG_COOKIE}, None, (200,)),
]


def workload(total, concurrency):
    """精确分配请求数，余数由前几个线程各多处理一次。"""
    if total < 1 or concurrency < 1:
        raise ValueError("NUM 和 CONC 均须大于零")
    count = min(total, concurrency)
    per, extra = divmod(total, count)
    return [per + (i < extra) for i in range(count)]


def worker(count, host, port, method, path, headers, body, expected, pause):
    latencies, codes, errors = [], Counter(), 0
    conn = None
    try:
        for i in range(count):
            if pause and i:
                time.sleep(pause)
            if conn is None:
                conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
            start = time.perf_counter()
            try:
                conn.request(method, path, body=body, headers=headers)
                resp = conn.getresponse()
                resp.read()
                codes[resp.status] += 1
                if resp.status in expected:
                    latencies.append((time.perf_counter() - start) * 1000)
            except (http.client.HTTPException, OSError):
                errors += 1
                conn.close()
                conn = None
    finally:
        if conn is not None:
            conn.close()
    return latencies, codes, errors


def pct(sorted_ms, p):
    if not sorted_ms:
        return None
    return sorted_ms[round(p / 100.0 * (len(sorted_ms) - 1))]


def run(name, method, path, headers, body, expected, *, local_port=None, num=NUM, concurrency=CONC, pause=0):
    if local_port is None:
        parsed = urllib.parse.urlsplit(BASE)
        if parsed.scheme != "http" or not parsed.hostname:
            raise ValueError("WAF_URL 需要 HTTP 地址")
        host, port = parsed.hostname, parsed.port or 80
    else:
        host, port = "127.0.0.1", local_port
    counts = workload(num, concurrency)
    hdrs = {"User-Agent": UA, "Connection": "keep-alive", "Accept": "*/*", **headers}
    samples, codes, errors = [], Counter(), 0
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=len(counts)) as pool:
        tasks = [pool.submit(worker, n, host, port, method, path, hdrs, body, expected, pause) for n in counts]
        for task in tasks:
            latencies, seen, failed = task.result()
            samples.extend(latencies)
            codes.update(seen)
            errors += failed
    elapsed = time.perf_counter() - start
    samples.sort()
    ok = len(samples)
    return {
        "name": name, "attempted": num, "concurrency": len(counts), "elapsed_s": elapsed, "pause_s": pause,
        "expected": list(expected), "codes": dict(sorted(codes.items())),
        "n": ok, "err": num - ok, "unexpected_http": num - ok - errors, "transport_errors": errors,
        "rps": ok / elapsed if elapsed else 0,
        "p50": pct(samples, 50), "p95": pct(samples, 95), "p99": pct(samples, 99),
        "max": samples[-1] if samples else None,
    }


def main():
    print(f"target={BASE} conc={CONC} num={NUM}；吞吐和延迟仅统计符合预期的响应，耗时单位 ms")
    failed = False
    for case in SCENARIOS:
        row = run(*case)
        times = "  ".join(f"{k}={row[k]:.2f}" if row[k] is not None else f"{k}=—"
                          for k in ("p50", "p95", "p99", "max"))
        print(f"{row['name']:<18} rps={row['rps']:8.1f}  {times}  n={row['n']}/{row['attempted']}  "
              f"err={row['err']}  unexpected={row['unexpected_http']}  "
              f"transport={row['transport_errors']}  codes={row['codes']}")
        failed |= row["err"] > 0
        time.sleep(1)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
