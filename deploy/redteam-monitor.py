#!/usr/bin/env python3
"""InroWAF 日志持续监测与可选的自动响应。

每轮：
  1. 扫描最近 N 分钟的 access.log / attack.log；
  2. 记录请求量、拦截率、Top 来源 IP / 规则 / URL / UA、管理台 401；
  3. 按 scenarios.json 判断重复攻击、敏感路径扫描和累犯：
       - 每个场景可独立配置 observe/ban、时间窗口和封禁秒数；
       - 通过管理 API 带 ttl 封禁，API 不可用时原子写 ipblacklist；
  4. 追加 JSONL 审计 + 人工可读日志 + 心跳文件。

    python3 deploy/redteam-monitor.py --no-ban --once
    python3 deploy/redteam-monitor.py --no-ban --interval 30
"""
import argparse
import base64
import collections
import datetime
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

try:
    import fcntl
except ImportError:
    fcntl = None

MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

ACCESS_RE = re.compile(
    r'^(\S+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+) "([^"]*)" "([^"]*)"(?: "([^"]*)")?(?: "([01])")?')

LOCAL_IPS = {"127.0.0.1", "::1", "unknown", "-"}


def local_addresses():
    """本机所有 IPv4 地址 + 回环，避免把自己的出口 IP 当成攻击者封掉。"""
    ips = set(LOCAL_IPS)
    for exe in ("ip", "/usr/sbin/ip", "/sbin/ip"):
        try:
            out = subprocess.check_output([exe, "-4", "-o", "addr", "show"], text=True)
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    ips.add(parts[3].split("/")[0])
            break
        except Exception:
            continue
    return ips


def parse_access_time(s):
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
    try:
        return datetime.datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").timestamp()
    except Exception:
        return None


def tail_lines(path, max_bytes=16 * 1024 * 1024):
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
                f.readline()
            return f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []


def waf_self_request(req):
    parts = req.split()
    target = parts[1].partition("?")[0] if len(parts) > 1 else ""
    return (target in ("/waf-status", "/waf-metrics", "/waf-admin")
            or target.startswith("/waf-admin/"))


def analyze(args, since, exclude):
    total = 0
    codes = collections.Counter()
    blocked_ip = collections.Counter()
    admin401 = collections.Counter()
    ua = collections.Counter()
    external = set()
    blocked_events = collections.defaultdict(list)
    attack_events = collections.defaultdict(list)

    for line in tail_lines(args.access):
        m = ACCESS_RE.match(line)
        if not m:
            continue
        ip, user, ts_raw, req, status_s, size, ref, ua_s, xff, waf_blocked = m.groups()
        ts = parse_access_time(ts_raw)
        if ts is None or ts < since or waf_self_request(req):
            continue

        status = int(status_s)
        total += 1
        codes[status] += 1
        ua[ua_s] += 1
        if ip not in exclude:
            external.add(ip)
        if waf_blocked == "1":
            blocked_ip[ip] += 1
            blocked_events[ip].append(ts)
        if status == 401:
            admin401[ip] += 1

    rules = collections.Counter()
    targets = collections.Counter()
    attack_ip = collections.Counter()
    for line in tail_lines(os.path.join(args.logdir, "attack.log")):
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        ts = parse_attack_time(parts[1].strip("[]"))
        if ts is None or ts < since:
            continue
        ip = parts[0]
        if ip not in exclude:
            external.add(ip)
        attack_ip[ip] += 1
        rules[parts[4]] += 1
        req = parts[2].split()
        # 兼容升级前含查询串的历史日志，只用原始路径做统计和场景判断。
        target = (req[1] if len(req) > 1 else parts[2]).partition("?")[0] or "-"
        targets[target] += 1
        attack_events[ip].append({"ts": ts, "path": target, "rule": parts[4]})

    blocked = sum(blocked_ip.values())
    return {
        "total": total,
        "blocked": blocked,
        "codes": dict(codes),
        "blocked_ip": blocked_ip,
        "attack_ip": attack_ip,
        "admin401": admin401,
        "rules": rules,
        "targets": targets,
        "ua": ua,
        "external": external,
        "blocked_events": blocked_events,
        "attack_events": attack_events,
    }


def current_bans(rule_dir):
    bans = {}
    try:
        with open(os.path.join(rule_dir, "ipblacklist"), "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                body, _, exp = line.partition("_")
                try:
                    expired = bool(exp) and int(exp) <= time.time()
                except ValueError:
                    continue
                if not expired:
                    bans[body] = exp or None
    except OSError:
        pass
    return bans


def read_ban_reasons(rule_dir):
    try:
        with open(os.path.join(rule_dir, "ban_reasons.json"), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def write_ban_reasons(rule_dir, reasons):
    path = os.path.join(rule_dir, "ban_reasons.json")
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(reasons, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def file_ban(rule_dir, ip, ttl, reason="值守模块自动封禁", scenario=""):
    path = os.path.join(rule_dir, "ipblacklist")
    with open(path + ".lock", "a") as lock:
        try:
            owner = os.stat(rule_dir)
            os.chown(lock.name, owner.st_uid, owner.st_gid)
            os.chmod(lock.name, 0o660)
        except (OSError, AttributeError):
            pass      # Windows、非 root/非属主时降级为不调整锁文件权限
        if fcntl:
            fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(path, "r", errors="replace") as f:
                text = f.read()
        except OSError:
            text = ""

        kept = []
        replacement = f"{ip}_{int(time.time()) + ttl}"
        for existing in text.splitlines():
            body = existing.split("_", 1)[0]
            if body != ip:
                kept.append(existing)
        kept.append(replacement)

        tmp = path + ".monitor.tmp"
        with open(tmp, "w") as f:
            f.write("\n".join(kept) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        reasons = read_ban_reasons(rule_dir)
        reasons[ip] = {"reason": reason, "scenario": scenario, "updated": time.time()}
        write_ban_reasons(rule_dir, reasons)
        return True


def api_ban(args, ip, ttl, reason="", scenario=""):
    if not args.admin_pass:
        return False, "no admin password"
    base = args.admin_url.rstrip("/")
    auth = base64.b64encode(
        f"{args.admin_user}:{args.admin_pass}".encode()).decode()

    def call(url, data=None):
        req = urllib.request.Request(url, data=data)
        req.add_header("Authorization", "Basic " + auth)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read().decode())

    try:
        tok = call(base + "?action=token")["token"]
        body = json.dumps({"action": "ban", "ip": ip, "ttl": ttl,
                           "reason": reason, "scenario": scenario, "token": tok}).encode()
        res = call(base, body)
        return bool(res.get("ok")), res.get("message", "")
    except Exception as e:
        return False, str(e)


def load_scenarios(path, window):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("场景配置必须是 JSON 对象")

    common = {"enabled", "type", "within_seconds", "action", "ban_seconds"}
    thresholds = {"blocked_requests", "different_sensitive_paths", "paths",
                  "previous_bans", "new_blocked_requests"}
    scenarios = []
    for name, raw in data.items():
        if not re.match(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$", name):
            raise ValueError(f"场景名称非法: {name!r}")
        if not isinstance(raw, dict):
            raise ValueError(f"场景 {name} 必须是对象")
        unknown = set(raw) - common - thresholds
        if unknown:
            raise ValueError(f"场景 {name} 含未知字段: {','.join(sorted(unknown))}")
        if not raw.get("enabled", True):
            continue

        kind = raw.get("type", name)
        if kind not in ("repeat_attack", "path_scan", "repeat_offender"):
            raise ValueError(f"场景 {name} 类型非法: {kind}")
        spec = dict(raw)
        spec["name"] = name
        spec["type"] = kind
        spec["action"] = raw.get("action", "ban")
        if spec["action"] not in ("ban", "observe"):
            raise ValueError(f"场景 {name} action 只能是 ban/observe")

        for field in ("within_seconds", "ban_seconds"):
            if type(raw.get(field)) is not int or raw[field] < 1:
                raise ValueError(f"场景 {name} 的 {field} 必须是正整数")
        if raw["ban_seconds"] > 31536000:
            raise ValueError(f"场景 {name} 的 ban_seconds 不能超过 31536000")
        if kind != "repeat_offender" and raw["within_seconds"] > window:
            raise ValueError(f"场景 {name} 的 within_seconds 不能大于 --window={window}")

        required = {
            "repeat_attack": ("blocked_requests",),
            "path_scan": ("different_sensitive_paths", "paths"),
            "repeat_offender": ("previous_bans", "new_blocked_requests"),
        }[kind]
        for field in required:
            if field == "paths":
                paths = raw.get(field)
                if (not isinstance(paths, list) or not paths
                        or any(not isinstance(p, str) or not p.startswith("/") for p in paths)):
                    raise ValueError(f"场景 {name} 的 paths 必须是非空绝对路径数组")
            elif type(raw.get(field)) is not int or raw[field] < 1:
                raise ValueError(f"场景 {name} 的 {field} 必须是正整数")
        scenarios.append(spec)
    return scenarios


def path_matches(path, patterns):
    path = path.split("?", 1)[0]
    for pattern in patterns:
        if pattern.endswith("*") and path.startswith(pattern[:-1]):
            return True
        if path == pattern or path.startswith(pattern.rstrip("/") + "/"):
            return True
    return False


def blocked_in_window(result, ip, cutoff):
    access = sum(1 for ts in result["blocked_events"].get(ip, []) if ts >= cutoff)
    attack = sum(1 for event in result["attack_events"].get(ip, []) if event["ts"] >= cutoff)
    return max(access, attack), access, attack


def scenario_decisions(args, result, state, now):
    matches = collections.defaultdict(list)

    def add(ip, spec, evidence):
        matches[ip].append({"scenario": spec["name"], "action": spec["action"],
                            "ban_seconds": spec["ban_seconds"], "evidence": evidence})

    for spec in args.scenarios:
        kind = spec["type"]
        within = spec["within_seconds"]
        cutoff = now - within

        if kind == "repeat_offender":
            ever = set(state.get("ever_banned", [])) | set(state.get("ban_counts", {}).keys())
            last_bans = state.get("last_ban", {})
            for ip in result["external"]:
                previous = state.get("ban_counts", {}).get(ip, 0)
                if ip in ever:
                    previous = max(previous, 1)
                if previous < spec["previous_bans"]:
                    continue
                if now - last_bans.get(ip, 0) > within:
                    continue
                count, _, _ = blocked_in_window(result, ip, now - args.window)
                if count >= spec["new_blocked_requests"]:
                    add(ip, spec, f"previous_bans={previous},new_blocked={count}")
            continue

        ips = set(result["blocked_events"]) | set(result["attack_events"])
        for ip in ips:
            if kind == "repeat_attack":
                count, access, attack = blocked_in_window(result, ip, cutoff)
                if count >= spec["blocked_requests"]:
                    add(ip, spec, f"blocked={count}/{within}s(access={access},attack_log={attack})")
            elif kind == "path_scan":
                paths = sorted({event["path"].split("?", 1)[0]
                                for event in result["attack_events"].get(ip, [])
                                if event["ts"] >= cutoff and path_matches(event["path"], spec["paths"])})
                if len(paths) >= spec["different_sensitive_paths"]:
                    evidence = f"sensitive_paths={len(paths)}/{within}s"
                    add(ip, spec, evidence)

    decisions = {}
    for ip, items in matches.items():
        action = "ban" if any(item["action"] == "ban" for item in items) else "observe"
        decisions[ip] = {
            "scenario": "+".join(item["scenario"] for item in items),
            "scenario_names": [item["scenario"] for item in items],
            "action": action,
            "base_ttl": max(item["ban_seconds"] for item in items),
            "evidence": "; ".join(item["evidence"] for item in items),
        }
    return decisions


def legacy_decisions(args, result, state, now):
    decisions = {}
    candidates = {}
    for ip, n in result["blocked_ip"].items():
        if n >= args.ban_blocked_threshold:
            candidates[ip] = max(candidates.get(ip, 0), n)
    for ip, n in result["attack_ip"].items():
        if n >= args.ban_attack_threshold:
            candidates[ip] = max(candidates.get(ip, 0), n)

    ever = set(state.get("ever_banned", [])) | set(state.get("ban_counts", {}).keys())
    last_bans = state.get("last_ban", {})
    for ip in result["external"]:
        if ip in ever and now - last_bans.get(ip, 0) <= args.recidivism_window:
            candidates[ip] = max(candidates.get(ip, 0), 1)

    for ip, n in candidates.items():
        decisions[ip] = {"scenario": "legacy", "scenario_names": ["legacy"],
                         "action": "ban", "base_ttl": args.ban_ttl,
                         "evidence": f"seen={n}/window"}
    return decisions


def respond(args, result, state, bans, decisions=None):
    responses = []
    now = time.time()
    if decisions is None:
        decisions = legacy_decisions(args, result, state, now)

    ordered = sorted(decisions.items(), key=lambda kv: kv[1]["base_ttl"], reverse=True)
    if args.no_ban:
        for ip, decision in ordered:
            if ip in args.exclude_ips or ip in bans:
                continue
            responses.append(
                f"WOULD-BAN {ip} scenario={decision['scenario']} "
                f"ttl={decision['base_ttl']}s {decision['evidence']} (observe mode)")
        return responses

    for ip, decision in ordered:
        if ip in args.exclude_ips or ip in bans:
            continue
        if decision["action"] == "observe":
            responses.append(
                f"OBSERVE {ip} scenario={decision['scenario']} {decision['evidence']}")
            continue

        last = state.get("last_ban", {}).get(ip, 0)
        if now - last < args.ban_cooldown:
            continue

        # 重复封禁时长翻倍（600 -> 1200 -> 2400 ... 上限 1h）
        counts = state.setdefault("ban_counts", {})
        next_count = counts.get(ip, 0) + 1
        ttl = min(decision["base_ttl"] * (2 ** (next_count - 1)), 3600)

        ok, msg = api_ban(args, ip, ttl, decision["evidence"], decision["scenario"])
        if not ok:
            ok = file_ban(args.rule_dir, ip, ttl, decision["evidence"], decision["scenario"])
            msg = "file fallback" if ok else msg

        if ok:
            counts[ip] = next_count
            state.setdefault("last_ban", {})[ip] = now
            ever_list = state.setdefault("ever_banned", [])
            if ip not in ever_list:
                ever_list.append(ip)
            line = (f"AUTO-BAN\t{ip}\tttl={ttl}s\tscenario={decision['scenario']}"
                    f"\t{decision['evidence']}\t{msg}")
            responses.append(line)
    return responses


def health_issues(data, state):
    """只根据已上报字段判断，旧版缺失的开关不等同于关闭。"""
    if not isinstance(data, dict):
        return ["invalid status"]
    issues = []
    if data.get("ready") != 1:
        issues.append("unready")
    if data.get("degraded") == 1:
        issues.append("degraded")
    if data.get("enabled") == 0:
        issues.append("WAF disabled")
    elif data.get("ready") == 1 and data.get("redirect") == 0:
        issues.append("observe mode")
    if data.get("attacklog") == 0:
        issues.append("attacklog off")
    if data.get("log_disabled") == 1:
        issues.append("log unavailable")
    if data.get("stats_available") == 0:
        issues.append("statistics unavailable")
    if data.get("redis_enabled") == 1 and data.get("redis_last_success") == 0:
        issues.append("Redis sync pending")

    # 首轮、首次出现或进程重启计数回落时仅更新基线。不可达时保留上次成功采样。
    previous = state.get("health_counters", {})
    current = {}
    for key in ("waf_failures", "fail_open", "fail_closed", "regex_errors",
                "log_dropped", "redis_sync_errors"):
        if key == "redis_sync_errors" and data.get("redis_enabled") != 1:
            continue
        value = data.get(key)
        if type(value) is not int or value < 0:
            continue
        current[key] = value
        last = previous.get(key)
        if last is not None and value > last:
            issues.append(f"{key} +{value - last} (total={value})")
    state["health_counters"] = current
    return issues


def check_health(args, state=None, responses=None):
    """返回完整健康摘要，可选地将本轮需要通知的变化追加到 responses。"""
    if not args.status_url:
        return None
    if state is None:
        state = {}
    try:
        with urllib.request.urlopen(args.status_url, timeout=3) as r:
            data = json.loads(r.read().decode())
        issues = health_issues(data, state)
    except urllib.error.HTTPError as e:
        issues = ["status endpoint HTTP %s" % e.code]
    except Exception as e:
        issues = ["unreachable: " + str(e)]

    if responses is not None:
        # 各项单独限频，持续状态每五分钟提醒一次，不掩盖新的计数增量。
        now = time.time()
        alerted = state.get("health_alerts", {})
        due = [msg for msg in issues if msg not in alerted or now - alerted[msg] >= 300]
        if due:
            responses.append("HEALTH " + "; ".join(due))
        state["health_alerts"] = {msg: now if msg in due else alerted[msg] for msg in issues}
    return "; ".join(issues) or None


def send_alert(args, text):
    path = os.path.join(args.report_dir, "alerts.log")
    with open(path, "a") as f:
        f.write(text + "\n")


def write_state(path, state):
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def one_cycle(args, state):
    now = time.time()
    since = now - args.window

    result = analyze(args, since, args.exclude_ips)
    new_ips = sorted(result["external"] - set(state.get("seen_ips", [])))
    state["seen_ips"] = sorted(set(state.get("seen_ips", [])) | result["external"])

    bans_now = current_bans(args.rule_dir)
    scenarios = getattr(args, "scenarios", None)
    decisions = (scenario_decisions(args, result, state, now)
                 if scenarios is not None else None)
    responses = respond(args, result, state, bans_now, decisions)

    # 封禁生命周期：新增 / 到期（自然到期会在这里留痕，而不是静默消失）
    known = state.get("known_bans")
    if known is None:
        known = bans_now                      # 首次运行只建基线，不刷噪音
    else:
        for ip, exp in sorted(bans_now.items()):
            if ip not in known:
                responses.append(f"BAN-ACTIVE {ip} expire={exp or 'permanent'}")
        for ip, exp in sorted(known.items()):
            if ip not in bans_now:
                responses.append(f"BAN-EXPIRED {ip} expire={exp or 'permanent'}")
    state["known_bans"] = bans_now


    # 沉寂一段时间后外部流量恢复：即使低于封禁阈值也要告警
    if result["external"] and "last_external_activity" in state:
        idle = now - state["last_external_activity"]
        if idle > args.resume_alert_gap:
            responses.append("EXTERNAL TRAFFIC RESUMED after %ds: %s"
                             % (int(idle), ",".join(sorted(result["external"]))))
    if result["external"]:
        state["last_external_activity"] = now

    health = check_health(args, state, responses)

    scenario_hits = collections.Counter()
    for decision in (decisions or {}).values():
        scenario_hits.update(decision["scenario_names"])

    record = {
        "ts": int(now),
        "window": args.window,
        "total": result["total"],
        "blocked": result["blocked"],
        "codes": result["codes"],
        "top_blocked_ip": result["blocked_ip"].most_common(5),
        "top_rules": result["rules"].most_common(5),
        "admin401": result["admin401"].most_common(5),
        "new_ips": new_ips,
        "health": health,
        "scenario_matches": dict(scenario_hits),
        "responses": responses,
    }

    os.makedirs(args.report_dir, exist_ok=True)
    with open(os.path.join(args.report_dir, "redteam.jsonl"), "a") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")

    rate = (result["blocked"] / result["total"] * 100) if result["total"] else 0
    line = (f"{time.strftime('%Y-%m-%d %H:%M:%S')}  req={result['total']} "
            f"blocked={result['blocked']} ({rate:.1f}%)")
    if result["blocked_ip"]:
        line += "  top=" + ", ".join(f"{ip}:{n}" for ip, n in result["blocked_ip"].most_common(3))
    if result["admin401"]:
        line += "  401=" + ", ".join(f"{ip}:{n}" for ip, n in result["admin401"].most_common(3))
    if scenario_hits:
        line += "  scenarios=" + ", ".join(f"{k}:{v}" for k, v in scenario_hits.most_common())
    if new_ips:
        line += "  NEW_IP=" + ",".join(new_ips)
        send_alert(args, f"{time.strftime('%Y-%m-%d %H:%M:%S')} NEW EXTERNAL IP: {','.join(new_ips)}")
    for r in responses:
        line += "\n  " + r
        send_alert(args, time.strftime('%Y-%m-%d %H:%M:%S') + "\t" + r)

    with open(os.path.join(args.report_dir, "redteam.log"), "a") as f:
        f.write(line + "\n")
    with open(os.path.join(args.report_dir, "heartbeat"), "w") as f:
        f.write(str(int(now)) + "\n")

    write_state(os.path.join(args.report_dir, "state.json"), state)

    print(line, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logdir", default="/var/log/nginx/waf")
    ap.add_argument("--access", default="/var/log/nginx/access.log")
    ap.add_argument("--rule-dir", default="/etc/nginx/conf/waf/wafconf")
    ap.add_argument("--report-dir", default="/var/log/nginx/waf/redteam")
    ap.add_argument("--window", type=int, default=300)
    ap.add_argument("--scenarios", default=os.path.join(os.path.dirname(__file__), "scenarios.json"),
                    help="行为场景 JSON；普通场景的 within_seconds 不能大于 --window")
    ap.add_argument("--interval", type=int, default=30)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--admin-url", default="http://127.0.0.1/waf-admin/api")
    ap.add_argument("--resume-alert-gap", type=int, default=600,
                    help="外部流量沉寂超过该秒数后恢复时告警")
    ap.add_argument("--recidivism-window", type=int, default=None,
                    help="旧模式：累犯立即再封的有效窗口，默认 24h；使用任一旧阈值参数时生效")
    ap.add_argument("--status-url", default="",
                    help="例如 http://127.0.0.1/waf-status；检查生效模式、日志、Redis 同步和故障增量")
    ap.add_argument("--admin-user", default="admin")
    ap.add_argument("--admin-pass-file", default="")
    ap.add_argument("--admin-pass", default="")
    ap.add_argument("--ban-blocked-threshold", type=int, default=None,
                    help="旧模式：access.log 拦截阈值，默认 20；使用后不加载场景配置")
    ap.add_argument("--ban-attack-threshold", type=int, default=None,
                    help="旧模式：attack.log 命中阈值，默认 10；使用后不加载场景配置")
    ap.add_argument("--ban-ttl", type=int, default=None,
                    help="旧模式：基础封禁秒数，默认 600；使用后不加载场景配置")
    ap.add_argument("--no-ban", action="store_true",
                    help="观察模式：只记录 WOULD-BAN，不真正封禁")
    ap.add_argument("--ban-cooldown", type=int, default=0,
                    help="同一 IP 两次自动封禁的最小间隔（默认 0，靠当前封禁列表去重）")
    ap.add_argument("--exclude-ip", action="append", default=[],
                    help="额外排除的 IP（本机地址会自动排除）")
    args = ap.parse_args()

    legacy = any(value is not None for value in (
        args.ban_blocked_threshold, args.ban_attack_threshold,
        args.ban_ttl, args.recidivism_window,
    ))
    if legacy:
        args.scenarios = None
    else:
        try:
            args.scenarios = load_scenarios(args.scenarios, args.window)
        except (OSError, ValueError, json.JSONDecodeError) as e:
            ap.error(f"读取场景配置失败: {e}")

    if args.ban_blocked_threshold is None:
        args.ban_blocked_threshold = 20
    if args.ban_attack_threshold is None:
        args.ban_attack_threshold = 10
    if args.ban_ttl is None:
        args.ban_ttl = 600
    if args.recidivism_window is None:
        args.recidivism_window = 86400

    args.exclude_ips = local_addresses() | set(args.exclude_ip or [])
    if not args.admin_pass and args.admin_pass_file:
        try:
            with open(args.admin_pass_file) as f:
                args.admin_pass = f.read().strip()
        except OSError:
            pass

    os.makedirs(args.report_dir, exist_ok=True)
    state = {}
    try:
        with open(os.path.join(args.report_dir, "state.json")) as f:
            state = json.load(f)
    except Exception:
        state = {}

    if args.once:
        one_cycle(args, state)
        return 0

    while True:
        try:
            one_cycle(args, state)
        except Exception as e:
            print(f"monitor error: {e}", file=sys.stderr, flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
