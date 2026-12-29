"""Paired OpenResty benchmark on loopback. See docs/testing.md for the protocol."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
from statistics import median
import subprocess
import sys

from bench import UA
from ci_engine import NGINX, get_status, instance
from integration import DENY_CASES
from mode_ci import request

CASES = ("get", "query", "json", "cookie")
MODES = ("bare", "inrowaf")
CONNECTIONS = 16
SETTINGS = "CCDeny=on\nurlCCrate=1000000/60\nipCCrate=1000000/60\n"


def message(case):
    path, payload = "/echo", b""
    headers = ["Host: localhost", "User-Agent: " + UA, "Accept: */*", "Connection: keep-alive"]
    if case == "query":
        path += "?page=2&sort=price&category=books&lang=en&limit=20"
    elif case == "json":
        payload = b'{"value":"' + b"a" * (4096 - 12) + b'"}'
        headers += ["Content-Type: application/json", f"Content-Length: {len(payload)}"]
    elif case == "cookie":
        headers.append("Cookie: sid=" + "a" * (4096 - 4))
    elif case != "get":
        raise ValueError(case)
    method = "POST" if payload else "GET"
    return ("\r\n".join([f"{method} {path} HTTP/1.1", *headers, "", ""])).encode("ascii") + payload


def configure(folder, enabled):
    """Keep the same listener, logging and body-consuming application in both arms."""
    path = folder / "nginx.conf"
    config = path.read_text("utf-8")
    prefix = config[:config.index("        location / {")]
    if enabled:
        monitor = config[config.index("        location = /waf-status {"):
                         config.index("        location = /waf-admin/api {")]
    else:
        # No init, worker or access hooks, shared dictionaries or WAF endpoints.
        prefix = prefix[:prefix.index("    lua_shared_dict ")] + prefix[prefix.index("    map $request_uri "):]
        monitor = ""
    text = prefix + monitor + """
        keepalive_requests 100000;
        location / {
            content_by_lua_block { ngx.req.read_body(); ngx.say("ok") }
        }
    }
}
"""
    for hook in ("init_by_lua_file", "init_worker_by_lua_block", "access_by_lua_file"):
        if text.count(hook) != int(enabled):
            raise RuntimeError(f"unexpected {hook} in benchmark fixture")
    path.write_text(text, "utf-8")


def probe(port):
    code, body, pid = request(port, "/echo")
    if code != 200 or body != b"ok\n" or not pid:
        raise RuntimeError(f"invalid echo response: HTTP {code}, worker={pid}")
    return int(pid)


def counters(port):
    state = get_status(port)
    if (not all(state[k] for k in ("ready", "enabled", "redirect", "attacklog", "stats_available",
                                   "rules_url", "rules_args", "rules_ua", "rules_cookie"))
            or any(state[k] for k in ("degraded", "regex_errors", "waf_failures", "log_disabled", "log_dropped"))):
        raise RuntimeError("WAF not healthy or detection disabled")
    code, body, _ = request(port, "/waf-metrics")
    if code != 200:
        raise RuntimeError(f"metrics HTTP {code}")
    totals = dict(re.findall(rb"^waf_(requests|blocked)_24h (\d+)$", body, re.M))
    return int(totals[b"requests"]), int(totals[b"blocked"])


def measure(client, enabled, cases, warmup, count, cpus):
    with instance(settings=SETTINGS, configure=lambda d: configure(d, enabled), probe=probe) as (_, port, _):
        pid = probe(port)
        if len(cpus) >= 2:
            os.sched_setaffinity(pid, cpus[:1])
        # Reuse a regression fixture outside the measured workload. Only INROWAF must block it.
        _, method, path, _, _, deny = DENY_CASES[0]
        if method != "GET" or deny != 403 or request(port, path)[0] != (403 if enabled else 200):
            raise RuntimeError("benchmark control request failed")
        if enabled:
            total, blocked = counters(port)
        rows = {}
        for case in cases:
            args = [client, str(port), str(CONNECTIONS), str(warmup), str(count)]
            try:
                if len(cpus) >= 2:
                    os.sched_setaffinity(0, cpus[1:])
                row = json.loads(subprocess.check_output(args, input=message(case), timeout=70))
            finally:
                if len(cpus) >= 2:
                    os.sched_setaffinity(0, cpus)
            if row["requests"] != CONNECTIONS * count or probe(port) != pid:
                raise RuntimeError("missing responses or worker restart")
            if enabled:
                total += CONNECTIONS * (warmup + count) + 1  # includes the PID probe
                if counters(port) != (total, blocked):
                    raise RuntimeError(f"unexpected WAF counters after {case}")
            rows[case] = row
        return rows


def summarize(rounds):
    summary = {}
    for case in CASES:
        data = {}
        for mode in MODES:
            data[mode] = {key: median(pair[mode][case][key] for pair in rounds)
                          for key in ("rps", "p50_ms", "p95_ms", "p99_ms")}
        base, active = (data[m] for m in MODES)
        data["loss_pct"] = 100 * (1 - active["rps"] / base["rps"])
        data["p95_delta_ms"] = active["p95_ms"] - base["p95_ms"]
        summary[case] = data
    return summary


def run(client, quick):
    n, warmup, count = (2, 4, 16) if quick else (6, 125, 2500)
    cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else []
    version = subprocess.check_output([NGINX, "-v"], stderr=subprocess.STDOUT, text=True).strip()
    info = {"server": version, "system": platform.system(), "arch": platform.machine(),
            "cpus": len(cpus) or os.cpu_count(), "split_cpu": len(cpus) >= 2,
            "connections": CONNECTIONS, "warmup": warmup * CONNECTIONS, "count": count * CONNECTIONS}
    if platform.system() == "Linux":
        cpu = re.search(r"^model name\s*:\s*(.+)$", Path("/proc/cpuinfo").read_text(), re.M)
        if cpu:
            info["cpu"] = cpu[1]
    rounds = []
    for i in range(n):
        pair = {}
        cases = CASES[i % len(CASES):] + CASES[:i % len(CASES)]
        for mode in MODES[::1 if i % 2 == 0 else -1]:
            print(f"Pair {i+1}/{n} {mode}", file=sys.stderr, flush=True)
            pair[mode] = measure(client, mode == "inrowaf", cases, warmup, count, cpus)
        rounds.append(pair)
    return {"environment": info, "rounds": rounds, "summary": summarize(rounds)}


def print_summary(rounds):
    print("## OpenResty with and without INROWAF\n")
    print(f"Median of {len(rounds)} runs per mode. Throughput in requests/s, P95 in ms.\n")
    print("|Case|Bare|INROWAF|Loss|Bare P95|INROWAF P95|Added P95|")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for name, row in summarize(rounds).items():
        a, b = row["bare"], row["inrowaf"]
        print(f"|{name}|{a['rps']:,.0f}|{b['rps']:,.0f}|{row['loss_pct']:.1f}%|"
              f"{a['p95_ms']:.3f}|{b['p95_ms']:.3f}|{row['p95_delta_ms']:+.3f}|")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--client", type=Path)
    source.add_argument("--summary", type=Path, help="render a saved report")
    parser.add_argument("--quick", action="store_true", help="smoke test only")
    args = parser.parse_args()
    if args.summary:
        print_summary(json.loads(args.summary.read_text("utf-8"))["rounds"])
    else:
        report = run(args.client.resolve(strict=True), args.quick)
        print(json.dumps(report, allow_nan=False))


if __name__ == "__main__":
    main()
