import collections
import contextlib
import datetime
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


monitor = load("redteam_monitor", ROOT / "deploy" / "redteam-monitor.py")
report = load("waf_report", ROOT / "deploy" / "waf-report.py")


def make_scenario(kind="repeat_attack", **overrides):
    spec = {
        "name": kind,
        "type": kind,
        "enabled": True,
        "within_seconds": 300,
        "action": "ban",
        "ban_seconds": 600,
        "blocked_requests": 10,
        "different_sensitive_paths": 2,
        "paths": ["/.git", "/.env"],
        "previous_bans": 1,
        "new_blocked_requests": 1,
    }
    spec.update(overrides)
    return spec


def make_result(ip, access=(), attacks=()):
    attack_events = [{"ts": ts, "path": path, "rule": "test-rule"} for ts, path in attacks]
    return {
        "blocked_events": {ip: list(access)},
        "attack_events": {ip: attack_events},
        "blocked_ip": collections.Counter({ip: len(access)}),
        "attack_ip": collections.Counter({ip: len(attacks)}),
        "external": {ip},
    }


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.access = self.dir / "access.log"
        stamp = datetime.datetime.now().strftime("%d/%b/%Y:%H:%M:%S %z")
        rows = [
            ("/ok", 200, "0"),
            ("/backend-denied", 403, "0"),
            ("/cc", 503, "1"),
            ("/rule", 403, "1"),
            ("/old-format", 403, None),
            ("/waf-admin/api?action=dashboard", 200, "0"),
            ("/waf-metrics", 200, "0"),
        ]
        with self.access.open("w") as f:
            for path, status, blocked in rows:
                suffix = f' "{blocked}"' if blocked is not None else ""
                f.write(
                    f'1.2.3.4 - - [{stamp}] "GET {path} HTTP/1.1" '
                    f'{status} 0 "-" "ua" "-"{suffix}\n'
                )
        (self.dir / "attack.log").write_text("")
        (self.dir / "ipblacklist").write_text("")

    def args(self, **overrides):
        values = {
            "access": str(self.access),
            "logdir": str(self.dir),
            "rule_dir": str(self.dir),
            "minutes": 60,
            "top": 10,
            "status_url": "",
        }
        values.update(overrides)
        return types.SimpleNamespace(**values)

    def behavior_args(self, scenarios, **overrides):
        values = {
            "scenarios": scenarios,
            "window": 300,
            "no_ban": False,
            "exclude_ips": set(),
            "ban_cooldown": 0,
            "rule_dir": str(self.dir),
            "admin_pass": "",
            "admin_url": "http://127.0.0.1/waf-admin/api",
        }
        values.update(overrides)
        return types.SimpleNamespace(**values)

    def test_only_explicit_waf_marker_counts_as_blocked(self):
        result = monitor.analyze(self.args(), time.time() - 60, set())
        self.assertEqual(result["total"], 5)
        self.assertEqual(result["blocked"], 2)
        self.assertEqual(result["blocked_ip"]["1.2.3.4"], 2)
        self.assertEqual(result["codes"][503], 1)
        self.assertEqual(len(result["blocked_events"]["1.2.3.4"]), 2)

    def test_report_uses_same_blocked_definition(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            report.snapshot(self.args())
        self.assertIn("被拦截 2", output.getvalue())

    def test_legacy_queries_are_not_reported_or_counted_as_distinct_paths(self):
        stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        rows = [
            f"192.0.2.1\t[{stamp}]\tGET /reports/a%3Fb?token=PRIVATE_MARKER{n}\tua\trule-1\n"
            for n in (1, 2)
        ]
        (self.dir / "attack.log").write_text("".join(rows))
        with self.access.open("a") as f:
            date = datetime.datetime.now().strftime("%d/%b/%Y:%H:%M:%S %z")
            f.write(f'192.0.2.1 - - [{date}] "GET /reports/a%3Fb HTTP/1.1" '
                    '403 0 "https://example.test/?source=PRIVATE_MARKER" "ua" "-" "1"\n')
        result = monitor.analyze(self.args(), time.time() - 60, set())
        self.assertEqual(result["targets"], {"/reports/a%3Fb": 2})
        self.assertEqual(result["blocked"], 3)
        self.assertEqual(result["rules"]["rule-1"], 2)
        self.assertNotIn("PRIVATE_MARKER", repr(result))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            report.snapshot(self.args())
        self.assertIn("/reports/a%3Fb", output.getvalue())
        self.assertIn("rule-1", output.getvalue())
        self.assertNotIn("PRIVATE_MARKER", output.getvalue())

    def test_health_reads_modes_and_keeps_old_status_compatible(self):
        old = {"ready": 1, "degraded": 0}
        self.assertEqual(monitor.health_issues(old, {}), [])
        self.assertEqual(monitor.health_issues(dict(old, enabled=1, redirect=1), {}), [])
        self.assertEqual(monitor.health_issues(dict(old, enabled=0, redirect=0), {}), ["WAF disabled"])
        self.assertEqual(monitor.health_issues(dict(old, enabled=1, redirect=0, attacklog=0), {}),
                         ["observe mode", "attacklog off"])
        self.assertEqual(monitor.health_issues(dict(old, log_disabled=1), {}), ["log unavailable"])
        self.assertEqual(monitor.health_issues(dict(old, stats_available=0), {}), ["statistics unavailable"])
        self.assertEqual(monitor.health_issues({"ready": 0, "degraded": 1}, {}),
                         ["unready", "degraded"])
        self.assertEqual(monitor.health_issues(dict(old, redis_enabled=1, redis_last_success=0), {}),
                         ["Redis sync pending"])
        self.assertEqual(monitor.health_issues(dict(old, redis_enabled=0, redis_last_success=0), {}), [])

    def test_health_counters_alert_only_on_new_events(self):
        state = {}
        sample = {"ready": 1, "redis_enabled": 1, "redis_last_success": 1000,
                  "waf_failures": 8, "fail_open": 5, "fail_closed": 3,
                  "regex_errors": 1, "redis_sync_errors": 4, "log_dropped": 9}
        self.assertEqual(monitor.health_issues(sample, state), [])
        changed = dict(sample, waf_failures=11, fail_open=7, fail_closed=4,
                       regex_errors=4, redis_sync_errors=5, log_dropped=11)
        alerts = monitor.health_issues(changed, state)
        for key in ("waf_failures", "fail_open", "fail_closed", "regex_errors",
                    "redis_sync_errors", "log_dropped"):
            self.assertIn(f"{key} +{changed[key] - sample[key]} (total={changed[key]})", alerts)
        self.assertEqual(monitor.health_issues(changed, state), [])
        self.assertEqual(monitor.health_issues(sample, state), [])  # 回落建立新基线
        self.assertEqual(monitor.health_issues(dict(sample, redis_enabled=0, redis_sync_errors=7), state), [])
        self.assertEqual(monitor.health_issues(dict(sample, redis_sync_errors=8), state), [])

    def test_monitor_cycle_reports_changes_during_standing_alert(self):
        args = self.args(report_dir=str(self.dir), window=300, status_url="mock://status",
                         scenarios=[], exclude_ips={"1.2.3.4"}, no_ban=True)
        state = {}
        for errors in (5, 5, 6, 6):
            payload = {"ready": 1, "enabled": 1, "redirect": 0, "regex_errors": errors}
            with mock.patch.object(monitor.urllib.request, "urlopen",
                                   return_value=io.BytesIO(json.dumps(payload).encode())), \
                    contextlib.redirect_stdout(io.StringIO()):
                monitor.one_cycle(args, state)
        alerts = (self.dir / "alerts.log").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(alerts), 2)
        self.assertIn("observe mode", alerts[0])
        self.assertIn("regex_errors +1", alerts[1])
        self.assertNotIn("observe mode", alerts[1])
        saved = json.loads((self.dir / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["health_counters"]["regex_errors"], 6)
        self.assertEqual((self.dir / "ipblacklist").read_text(), "")

    def test_expired_bans_are_not_current(self):
        now = int(time.time())
        (self.dir / "ipblacklist").write_text(
            f"1.1.1.1_{now - 10}\n2.2.2.2_{now + 100}\n3.3.3.3\n"
        )
        self.assertEqual(set(monitor.current_bans(str(self.dir))), {"2.2.2.2", "3.3.3.3"})

    def test_file_fallback_replaces_existing_expiry(self):
        self.assertTrue(monitor.file_ban(str(self.dir), "4.4.4.4", 60))
        first = monitor.current_bans(str(self.dir))["4.4.4.4"]
        self.assertTrue(monitor.file_ban(str(self.dir), "4.4.4.4", 600))
        second = monitor.current_bans(str(self.dir))["4.4.4.4"]
        self.assertGreater(int(second), int(first) + 300)
        reasons = monitor.read_ban_reasons(str(self.dir))
        self.assertEqual(reasons["4.4.4.4"]["reason"], "值守模块自动封禁")

    def test_default_scenarios_are_valid(self):
        scenarios = monitor.load_scenarios(str(ROOT / "deploy" / "scenarios.json"), 300)
        self.assertEqual([s["name"] for s in scenarios],
                         ["repeat_attack", "path_scan", "repeat_offender"])
        self.assertEqual(scenarios[0]["blocked_requests"], 10)
        self.assertEqual(scenarios[2]["ban_seconds"], 3600)

    def test_invalid_scenario_is_rejected(self):
        path = self.dir / "bad-scenarios.json"
        path.write_text(json.dumps({
            "repeat_attack": {
                "within_seconds": 301,
                "ban_seconds": 600,
                "blocked_requests": 10,
                "unknown_option": True,
            }
        }))
        with self.assertRaisesRegex(ValueError, "未知字段"):
            monitor.load_scenarios(str(path), 300)
        path.write_text(json.dumps({
            "repeat_attack": {
                "within_seconds": 301,
                "ban_seconds": 600,
                "blocked_requests": 10,
            }
        }))
        with self.assertRaisesRegex(ValueError, "--window"):
            monitor.load_scenarios(str(path), 300)

    def test_repeat_attack_threshold_and_no_double_count(self):
        ip = "203.0.113.10"
        args = self.behavior_args([make_scenario()])
        now = time.time()
        result = make_result(ip, [now - 10] * 9, [(now - 10, "/a")] * 9)
        self.assertEqual(monitor.scenario_decisions(args, result, {}, now), {})

        result = make_result(ip, [now - 10] * 10, [(now - 10, "/a")] * 10)
        decisions = monitor.scenario_decisions(args, result, {}, now)
        self.assertIn(ip, decisions)
        self.assertIn("blocked=10/300s", decisions[ip]["evidence"])
        self.assertNotIn("blocked=20", decisions[ip]["evidence"])

    def test_path_scan_counts_distinct_sensitive_paths_only(self):
        ip = "203.0.113.11"
        args = self.behavior_args([make_scenario("path_scan", within_seconds=120)])
        now = time.time()
        result = make_result(ip, attacks=[
            (now - 10, "/.git/config"),
            (now - 9, "/.git/config?again=1"),
            (now - 8, "/.env"),
            (now - 7, "/debug"),
            (now - 500, "/.git/HEAD"),
        ])
        decisions = monitor.scenario_decisions(args, result, {}, now)
        self.assertIn(ip, decisions)
        self.assertIn("sensitive_paths=2/120s", decisions[ip]["evidence"])

    def test_repeat_offender_needs_history_and_new_attack(self):
        ip = "203.0.113.12"
        args = self.behavior_args([make_scenario("repeat_offender", within_seconds=86400,
                                                ban_seconds=3600)])
        now = time.time()
        result = make_result(ip, attacks=[(now - 1, "/.env")])
        self.assertEqual(monitor.scenario_decisions(args, result, {}, now), {})
        state = {"ban_counts": {ip: 1}, "last_ban": {ip: now - 100}}
        decisions = monitor.scenario_decisions(args, result, state, now)
        self.assertEqual(decisions[ip]["base_ttl"], 3600)

    def test_observe_action_does_not_write_blacklist(self):
        ip = "203.0.113.13"
        spec = make_scenario(action="observe", blocked_requests=1)
        args = self.behavior_args([spec])
        now = time.time()
        result = make_result(ip, attacks=[(now, "/.env")])
        decisions = monitor.scenario_decisions(args, result, {}, now)
        responses = monitor.respond(args, result, {}, {}, decisions)
        self.assertEqual(len(responses), 1)
        self.assertTrue(responses[0].startswith("OBSERVE"))
        self.assertEqual(monitor.current_bans(str(self.dir)), {})

    def test_global_observe_mode_preserves_scenario_reason(self):
        ip = "203.0.113.14"
        args = self.behavior_args([make_scenario(blocked_requests=1)], no_ban=True)
        now = time.time()
        result = make_result(ip, attacks=[(now, "/.env")])
        decisions = monitor.scenario_decisions(args, result, {}, now)
        responses = monitor.respond(args, result, {}, {}, decisions)
        self.assertIn("WOULD-BAN", responses[0])
        self.assertIn("scenario=repeat_attack", responses[0])
        self.assertEqual(monitor.current_bans(str(self.dir)), {})

    def test_real_ban_uses_scenario_ttl_and_escalates(self):
        ip = "203.0.113.15"
        args = self.behavior_args([make_scenario(blocked_requests=1)])
        now = time.time()
        result = make_result(ip, attacks=[(now, "/.env")])
        state = {}
        decisions = monitor.scenario_decisions(args, result, state, now)
        responses = monitor.respond(args, result, state, {}, decisions)
        self.assertIn("ttl=600s", responses[0])
        self.assertIn("scenario=repeat_attack", responses[0])
        self.assertEqual(state["ban_counts"][ip], 1)
        reason = monitor.read_ban_reasons(str(self.dir))[ip]
        self.assertEqual(reason["scenario"], "repeat_attack")
        self.assertIn("blocked=1/300s", reason["reason"])

        decisions = monitor.scenario_decisions(args, result, state, now)
        responses = monitor.respond(args, result, state, {}, decisions)
        self.assertIn("ttl=1200s", responses[0])
        self.assertEqual(state["ban_counts"][ip], 2)

    def test_current_ban_is_not_written_twice(self):
        ip = "203.0.113.17"
        args = self.behavior_args([make_scenario(blocked_requests=1)])
        now = time.time()
        result = make_result(ip, attacks=[(now, "/.env")])
        state = {}
        decisions = monitor.scenario_decisions(args, result, state, now)
        self.assertEqual(monitor.respond(args, result, state, {ip: "600"}, decisions), [])
        self.assertEqual(state, {})

    def test_excluded_ip_is_never_auto_banned(self):
        ip = "203.0.113.16"
        args = self.behavior_args([make_scenario(blocked_requests=1)], exclude_ips={ip})
        now = time.time()
        result = make_result(ip, attacks=[(now, "/.env")])
        state = {}
        decisions = monitor.scenario_decisions(args, result, state, now)
        self.assertEqual(monitor.respond(args, result, state, {}, decisions), [])
        self.assertEqual(state, {})

    def test_report_shows_scenario_hits_and_decisions(self):
        report_dir = self.dir / "redteam"
        report_dir.mkdir()
        record = {
            "ts": int(time.time()),
            "scenario_matches": {"repeat_attack": 2},
            "responses": ["WOULD-BAN 203.0.113.20 scenario=repeat_attack ttl=600s"],
        }
        (report_dir / "redteam.jsonl").write_text(json.dumps(record) + "\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            report.snapshot(self.args(report_dir=str(report_dir)))
        self.assertIn("repeat_attack", output.getvalue())
        self.assertIn("WOULD-BAN", output.getvalue())

    def test_state_write_is_atomic_and_readable(self):
        path = self.dir / "state.json"
        monitor.write_state(str(path), {"ban_counts": {"1.2.3.4": 2}})
        self.assertEqual(json.loads(path.read_text())["ban_counts"]["1.2.3.4"], 2)
        self.assertFalse(list(self.dir.glob("state.json.*.tmp")))


if __name__ == "__main__":
    unittest.main()
