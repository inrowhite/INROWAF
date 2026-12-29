#!/usr/bin/env python3
"""ngx-lua-waf 巡检脚本：看最近一段时间被谁打、命中什么规则、管理台是否被爆破。

    python3 deploy/waf-report.py --minutes 60
    python3 deploy/waf-report.py --watch 30
    python3 deploy/waf-report.py \
        --logdir /var/log/nginx/waf \
        --access /var/log/nginx/access.log \
        --status-url http://127.0.0.1/waf-status

只用标准库，可在机器上直接跑（不需要 requests）。
"""
import argparse
import collections
import datetime
import json
import os
import re
import sys
import time
import urllib.request

MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

# combined + xff（waf_main 格式）
ACCESS_RE = re.compile(
    r'^(\S+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+) "([^"]*)" "([^"]*)"(?: "([^"]*)")?(?: "([01])")?')


def parse_access_time(s):
    # 01/Jan/2025:12:00:00 -0500
    try:
        d, mon, rest = s.split("/", 2)
        y, hms = rest.split(":", 1)
        h, mi, sec_zone = hms.split(":", 2)
        sec = sec_zone.split(" ")[0]
        return datetime.datetime(int(y), MONTHS[mon], int(d),
                                 int(h), int(mi), int(sec)).timestamp()
    except Exception:
        return None


def parse_attack_time(s):
    # 2025-01-01 12:00:00.123
    try:
        return datetime.datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").timestamp()
    except Exception:
        return None


def waf_self_request(req):
    parts = req.split()
    target = parts[1].partition("?")[0] if len(parts) > 1 else ""
    return (target in ("/waf-status", "/waf-metrics", "/waf-admin")
            or target.startswith("/waf-admin/"))


def tail_text(path, max_bytes=32 * 1024 * 1024):
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
                f.readline()  # 丢弃半行
            return f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []


def fmt(n):
    return f"{n:,}"


def snapshot(args):
    now = time.time()
    since = now - args.minutes * 60

    total = 0
    codes = collections.Counter()
    block_ip = collections.Counter()
    auth401_ip = collections.Counter()
    ua = collections.Counter()
    ips = collections.Counter()

    for line in tail_text(args.access):
        m = ACCESS_RE.match(line)
        if not m:
            continue
        ip, user, ts_raw, req, status_s, size, ref, ua_s, xff, waf_blocked = m.groups()
        ts = parse_access_time(ts_raw)
        if ts is None or ts < since or waf_self_request(req):
            continue

        status = int(status_s)
        total += 1
        ips[ip] += 1
        codes[status] += 1
        ua[ua_s] += 1
        if waf_blocked == "1":
            block_ip[ip] += 1
        if status == 401:
            auth401_ip[ip] += 1

    rules = collections.Counter()
    targets = collections.Counter()
    attack_ips = collections.Counter()
    for line in tail_text(os.path.join(args.logdir, "attack.log")):
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        ts = parse_attack_time(parts[1].strip("[]"))
        if ts is None or ts < since:
            continue
        attack_ips[parts[0]] += 1
        rules[parts[4]] += 1
        req = parts[2].split()
        # 旧版 attack.log 可能保留了查询参数。聚合和输出都只保留路径。
        target = (req[1] if len(req) > 1 else parts[2]).partition("?")[0] or "-"
        targets[target] += 1

    blocked = sum(block_ip.values())

    print(f"WAF 巡检  时间窗口: 最近 {args.minutes} 分钟  ({time.strftime('%Y-%m-%d %H:%M:%S')})")
    print("=" * 78)
    print(f"请求总数 {fmt(total)}   被拦截 {fmt(blocked)}   拦截率 "
          f"{(blocked / total * 100 if total else 0):.2f}%")
    print("状态码: " + "  ".join(f"{k}:{fmt(v)}" for k, v in sorted(codes.items())))

    def top(title, counter, fmt_key=lambda k: k, limit=None):
        items = counter.most_common(limit or args.top)
        print(f"\n{title}")
        if not items:
            print("  (无)")
            return
        width = max((len(fmt_key(k)) for k, _ in items), default=0)
        for k, v in items:
            print(f"  {fmt(v):>8}  {fmt_key(k):<{width}}")

    top("被拦截最多的来源 IP", block_ip)
    top("攻击来源（按 attack.log）", attack_ips)
    top("命中规则 Top", rules, lambda k: k[:70])
    top("被攻击的 URL Top", targets, lambda k: k[:70])
    top("User-Agent Top", ua, lambda k: k[:70])

    if auth401_ip:
        print("\n!! 管理台 401（Basic 认证失败）来源：")
        for ip, n in auth401_ip.most_common(args.top):
            print(f"  {fmt(n):>8}  {ip}")
    else:
        print("\n管理台 401：无")

    # 当前封禁
    banned = []
    for line in tail_text(os.path.join(args.rule_dir, "ipblacklist"), 1024 * 1024):
        line = line.strip()
        if line and not line.startswith("#"):
            _, _, expire = line.partition("_")
            try:
                expired = bool(expire) and int(expire) <= time.time()
            except ValueError:
                continue
            if not expired:
                banned.append(line)
    print(f"\n当前封禁条目: {len(banned)}")
    for b in banned[:args.top]:
        print(f"  {b}")

    scenario_hits = collections.Counter()
    decisions = []
    report_dir = getattr(args, "report_dir", os.path.join(args.logdir, "redteam"))
    for line in tail_text(os.path.join(report_dir, "redteam.jsonl"), 4 * 1024 * 1024):
        try:
            record = json.loads(line)
        except (ValueError, TypeError):
            continue
        if record.get("ts", 0) < since:
            continue
        scenario_hits.update(record.get("scenario_matches", {}))
        for response in record.get("responses", []):
            if response.startswith(("AUTO-BAN", "WOULD-BAN", "OBSERVE")):
                decisions.append(response)

    print("\n行为场景命中（值守周期累计）")
    if scenario_hits:
        for name, count in scenario_hits.most_common(args.top):
            print(f"  {fmt(count):>8}  {name}")
    else:
        print("  (无)")
    if decisions:
        print("最近场景决策")
        for decision in decisions[-args.top:]:
            print("  " + decision)

    if args.status_url:
        try:
            with urllib.request.urlopen(args.status_url, timeout=3) as r:
                print("\n/waf-status: " + r.read().decode("utf-8", "replace"))
        except Exception as e:
            print(f"\n/waf-status 读取失败: {e}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logdir", default="/var/log/nginx/waf")
    ap.add_argument("--access", default="/var/log/nginx/access.log")
    ap.add_argument("--rule-dir", default="/etc/nginx/conf/waf/wafconf")
    ap.add_argument("--report-dir", default="/var/log/nginx/waf/redteam")
    ap.add_argument("--minutes", type=int, default=60)
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--watch", type=int, default=0, help="每 N 秒刷新一次")
    ap.add_argument("--status-url", default="")
    args = ap.parse_args()

    if not args.watch:
        snapshot(args)
        return 0

    try:
        while True:
            os.system("clear" if os.environ.get("TERM") else "")
            snapshot(args)
            time.sleep(args.watch)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
