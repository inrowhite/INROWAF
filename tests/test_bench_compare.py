"""Protect the workloads, response checks and aggregation used in published benchmarks."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bench_compare as bench


class ComparisonTests(unittest.TestCase):
    def test_requests(self):
        plain, query, post, cookie = map(bench.message, bench.CASES)
        self.assertTrue(plain.startswith(b"GET /echo HTTP/1.1\r\n"))
        self.assertEqual(query.split(b" ")[1].count(b"="), 5)
        head, body = post.split(b"\r\n\r\n")
        self.assertIn(b"Content-Length: 4096", head)
        self.assertEqual(len(body), 4096)
        self.assertIn("value", json.loads(body))
        self.assertEqual(len(cookie.split(b"Cookie: ")[1].split(b"\r\n")[0]), 4096)

    def test_real_baseline_has_no_waf_hooks(self):
        template = Path(__file__).with_name("ci-nginx.conf").read_text("utf-8")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "nginx.conf"
            for enabled in (False, True):
                path.write_text(template.replace("__LOG_FORMAT__", "map $request_uri $path {}")
                                .replace("__STATUS_LOCATIONS__", "location = /waf-status {}")
                                .replace("__ADMIN_LOCATIONS__", "location = /waf-admin/api {}"), "utf-8")
                bench.configure(path.parent, enabled)
                text = path.read_text("utf-8")
                for marker in ("init_by_lua_file", "access_by_lua_file", "lua_shared_dict", "/waf-status"):
                    self.assertEqual(marker in text, enabled)
                self.assertIn("ngx.req.read_body()", text)
                self.assertNotIn("/waf-admin/api", text)

    def test_difference_of_medians(self):
        def sample(rps, latency):
            row = dict(rps=rps, p50_ms=1, p95_ms=latency, p99_ms=10)
            return dict.fromkeys(bench.CASES, row)
        rounds = [dict(bare=sample(a, 2), inrowaf=sample(b, 5))
                  for a, b in [(80, 70), (120, 80), (500, 90), (70, 60)]]
        row = bench.summarize(rounds)["get"]
        self.assertEqual(row["loss_pct"], 25)
        self.assertEqual(row["p95_delta_ms"], 3)

    @patch.object(bench, "get_status")
    def test_unhealthy_engine_invalidates_results(self, status):
        health = dict(ready=1, enabled=1, redirect=1, attacklog=1, stats_available=1,
                      rules_url=1, rules_args=1, rules_ua=1, rules_cookie=1, degraded=0,
                      regex_errors=0, waf_failures=0, log_disabled=0, log_dropped=0)
        for field, value in health.items():
            status.return_value = {**health, field: 1 - value}
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                bench.counters(8080)
