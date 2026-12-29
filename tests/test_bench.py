"""仅用模拟响应检查基准计数与采样，不启动服务或访问网络。"""
import unittest
from unittest.mock import Mock, patch

import bench
import bench_local


class BenchTests(unittest.TestCase):
    def test_exact_workload(self):
        self.assertEqual(bench.workload(7, 3), [3, 2, 2])
        self.assertEqual(bench.workload(2, 5), [1, 1])
        for args in [(0, 1), (1, 0), (1, -1)]:
            with self.assertRaises(ValueError):
                bench.workload(*args)

    @patch.object(bench, "BASE", "http://unused.invalid")
    @patch.object(bench.http.client, "HTTPConnection")
    def test_only_expected_responses_contribute_to_throughput_and_latency(self, connection):
        client = connection.return_value
        client.getresponse.side_effect = [Mock(status=200), Mock(status=403), OSError(), Mock(status=200)]
        with patch.object(bench.time, "perf_counter", side_effect=[0, 0, .125, .125, .5, .75, 1, 2]):
            row = bench_local.run_local(8080, bench_local.CASES[0], num=4, concurrency=1)
        self.assertEqual(client.request.call_count, 4)
        self.assertEqual(connection.call_count, 2)
        for call in connection.call_args_list:
            self.assertEqual(call.args, ("127.0.0.1", 8080))
        self.assertEqual(row["codes"], {200: 2, 403: 1})
        self.assertEqual((row["attempted"], row["n"], row["err"]), (4, 2, 2))
        self.assertEqual((row["unexpected_http"], row["transport_errors"]), (1, 1))
        self.assertEqual(row["rps"], 1)
        self.assertEqual((row["p50"], row["p95"], row["p99"], row["max"]), (125, 250, 250, 250))

    @patch.object(bench.http.client, "HTTPConnection")
    def test_no_success_has_no_latency(self, connection):
        connection.return_value.getresponse.return_value.status = 429
        row = bench_local.run_local(8080, bench_local.CASES[0], num=7, concurrency=3)
        self.assertEqual((row["codes"], row["err"], row["rps"]), ({429: 7}, 7, 0))
        self.assertTrue(all(row[k] is None for k in ("p50", "p95", "p99", "max")))

    def test_local_request_sizes(self):
        _, body, cookie, query = bench_local.CASES
        self.assertEqual(len(body[4]), 4096)
        self.assertEqual(len(cookie[3]["Cookie"].encode("ascii")), 4096)
        self.assertEqual(len(query[2].split("?", 1)[1].encode("ascii")), 4096)
        self.assertTrue(all(case[-1] == (200,) for case in bench_local.CASES))

    def test_worker_restart_does_not_fabricate_cpu_metrics(self):
        with patch.object(bench_local, "sample_worker", side_effect=[(10, 1., 400), (11, .5, 300)]):
            self.assertIsNone(bench_local.measure(None, dict)["worker"])


if __name__ == "__main__":
    unittest.main()
