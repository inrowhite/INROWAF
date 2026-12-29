#!/usr/bin/env python3
"""使用临时 OpenResty 对比当前版本和提取的本地基线。仅发送普通回环请求。

python tests/bench_local.py --baseline build/bench-baseline --output build/bench-report.json
加 --with-list-update 可在单独的临时实例内测量名单更新期间的延迟。
延迟单位为毫秒，CPU 秒为整组任务期间的 worker 进程增量，RSS 为结束时字节数。
"""
import argparse
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import time

import bench
from ci_engine import ROOT, get_status, instance

try:
    import psutil
except ImportError:
    psutil = None


NUM, CONC = 300, 4
CASES = [
    ("short", "GET", "/echo", {}, None, (200,)),
    ("body_4KiB", "POST", "/echo", {"Content-Type": "text/plain"}, b"a" * 4096, (200,)),
    ("cookie_4KiB", "GET", "/echo", {"Cookie": "sid=" + "a" * 4092}, None, (200,)),
    ("query_4KiB", "GET", "/echo?q=" + "a" * 4094, {}, None, (200,)),
]


def sample_worker(proc):
    """只量临时 master 的直接子进程。单 worker 缺失或发生重启时不推算指标。"""
    if not psutil:
        return None
    try:
        workers = psutil.Process(proc.pid).children()
        if len(workers) != 1:
            return None
        worker = workers[0]
        cpu = worker.cpu_times()
        return worker.pid, cpu.user + cpu.system, worker.memory_info().rss
    except psutil.Error:
        return None


def measure(proc, task):
    before = sample_worker(proc)
    start = time.perf_counter()
    result = task()
    elapsed = time.perf_counter() - start
    after = sample_worker(proc)
    result["worker"] = None
    if before and after and before[0] == after[0] and elapsed > 0:
        cpu = after[1] - before[1]
        result["worker"] = {"cpu_s": cpu, "cpu_pct_one_core": 100 * cpu / elapsed,
                            "rss_bytes": after[2], "elapsed_s": elapsed}
    return result


def headers(env):
    pair = env["WAF_ADMIN_USER"] + ":" + env["WAF_ADMIN_PASS"]
    return {"Authorization": "Basic " + b64encode(pair.encode()).decode("ascii")}


def run_local(port, case, num=NUM, concurrency=CONC, pause=0):
    return bench.run(*case, local_port=port, num=num, concurrency=concurrency, pause=pause)


def alongside_dashboard(port, env):
    """管理查询单独计时，不将后台请求数累加到业务吞吐量。"""
    dashboard = ("dashboard_30d", "GET", "/waf-admin/api?action=dashboard&window=30d",
                 headers(env), None, (200,))
    with ThreadPoolExecutor(max_workers=1) as pool:
        admin = pool.submit(run_local, port, dashboard, 6, 1)
        row = run_local(port, CASES[0])
        row["name"] = "short_with_dashboard"
        row["dashboard"] = admin.result()
        return row


def list_update(source):
    # 覆盖 worker 启动后的首次维护与各 worker 的版本刷新。线程间隔不计入单次请求耗时。
    with instance(settings="CCDeny=off\n", source=source) as (proc, port, env):
        path = Path(env["WAF_CI_DIR"]) / "waf/wafconf/ipblacklist"
        tmp = path.with_suffix(".new")
        tmp.write_text("".join(f"198.18.{i // 256}.{i % 256}\n" for i in range(512)), "ascii")
        tmp.replace(path)
        row = measure(proc, lambda: run_local(port, CASES[0], pause=.04))
        row["name"] = "paced_short_with_list_update"
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            client.request("GET", "/waf-admin/api?action=dashboard&window=1h", headers=headers(env))
            response = client.getresponse()
            if response.status != 200:
                raise RuntimeError(f"名单更新核对失败 HTTP {response.status}")
            row["loaded_entries"] = json.loads(response.read())["waf"]["local_entries"]
        finally:
            client.close()
        return row


def benchmark(source, with_list_update, long_fields=False, worker_cpu=None):
    rows = []
    with instance(settings="CCDeny=off\n", source=source) as (proc, port, env):
        if worker_cpu is not None:
            worker, = psutil.Process(proc.pid).children()
            worker.cpu_affinity([worker_cpu])
            if worker.cpu_affinity() != [worker_cpu]:
                raise RuntimeError("临时 worker 的 CPU 亲和性设置未生效")
        start = get_status(port)
        if not (start["ready"] and start["enabled"] and not start["degraded"]):
            raise RuntimeError("测试实例未就绪、未启用或已降级")
        for case in CASES[1:] if long_fields else CASES:
            if run_local(port, case, num=12)["err"]:
                raise RuntimeError(f"{case[0]} 预热未返回预期状态")
            rows.append(measure(proc, lambda: run_local(port, case, num=1500 if long_fields else NUM)))

        # 只在临时目录生成可复现的正常格式事件。看板从冷缓存开始。
        if not long_fields:
            stamp = time.strftime("%Y-%m-%d %H:%M:%S")
            path = Path(env["WAF_CI_DIR"]) / "logs/waf/attack.log"
            with path.open("a", encoding="utf-8", newline="\n") as f:
                for i in range(1024):
                    f.write(f"192.0.2.{i % 240 + 1}\t[{stamp}]\tGET /item/{i}\ttest\tlabel-{i % 30}\n")
            rows.append(measure(proc, lambda: alongside_dashboard(port, env)))
        end = get_status(port)

    if with_list_update:
        rows.append(list_update(source))
    ok = (end["ready"] and end["enabled"] and not end["degraded"]
          and end["regex_errors"] == 0 and end["waf_failures"] == 0
          and all(not r["err"] and not r.get("dashboard", {}).get("err")
                  and r.get("loaded_entries", 512) == 512 for r in rows))
    return {"passed": ok, "before": start, "after": end, "cases": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, help="包含 waf/ 的基线目录")
    parser.add_argument("--output", type=Path, help="可选 JSON 文件路径")
    scenarios = parser.add_mutually_exclusive_group()
    scenarios.add_argument("--with-list-update", action="store_true", help="附加固定节奏的名单更新测试")
    scenarios.add_argument("--long-fields", action="store_true", help="只测长字段，每组 1500 次")
    parser.add_argument("--current-first", action="store_true", help="先测当前版，便于交替运行")
    parser.add_argument("--worker-cpu", type=int, help="长字段对照时将临时 worker 绑定到指定逻辑 CPU")
    args = parser.parse_args()
    if args.worker_cpu is not None and (not args.long_fields or not psutil):
        parser.error("--worker-cpu 只用于长字段专项，需安装 psutil")
    report = {"num": 1500 if args.long_fields else NUM, "concurrency": CONC, "latency_unit": "ms", "cc": "off",
              "psutil": psutil.__version__ if psutil else None, "worker_cpu": args.worker_cpu}
    runs = {"current": ROOT}
    if args.baseline:
        runs = {"baseline": args.baseline.resolve(), **runs}
        if args.current_first:
            runs = dict(reversed(list(runs.items())))
    for name, source in runs.items():
        if not (source / "waf/config.lua").is_file():
            parser.error(f"找不到 {source}/waf/config.lua")
        report[name] = benchmark(source, args.with_list_update, args.long_fields, args.worker_cpu)
    text = json.dumps(report, indent=2, allow_nan=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
    print(text)
    return int(not all(report[key]["passed"] for key in runs))


if __name__ == "__main__":
    raise SystemExit(main())
