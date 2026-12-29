"""验证重载的同步条件和单次响应断言，不依赖真实进程的调度顺序。"""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import mode_ci


class ModeReloadTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.env = {"WAF_CI_DIR": directory.name}
        self.exited = Path(directory.name) / "logs/worker-10.exited"
        self.exited.parent.mkdir()
        self.proc = Mock(args=["nginx"])
        self.proc.poll.return_value = None

    def reload(self, statuses):
        # 不把模拟 PID 的成功信息混入实际引擎日志。
        with (
            patch.object(mode_ci.subprocess, "run"),
            patch.object(mode_ci.time, "sleep"),
            patch.object(mode_ci, "worker_status", side_effect=statuses),
            redirect_stdout(StringIO()),
        ):
            return mode_ci.reload_until(self.proc, 8080, self.env, {"redirect": 1})

    def test_new_status_can_precede_old_worker_exit(self):
        # 先读到新配置，下一条连接又被旧 worker 接收。复用 PID 的陈旧标记无效。
        self.exited.touch()

        def statuses():
            yield 10, {"redirect": 0}
            self.assertFalse(self.exited.exists())
            yield 20, {"redirect": 1}
            yield 10, {"redirect": 0}
            self.exited.touch()
            yield 20, {"redirect": 1}

        self.assertEqual(self.reload(statuses()), 20)
        self.assertTrue(self.exited.is_file())

    def test_missing_exit_marker_times_out_even_with_matching_status(self):
        with patch.object(mode_ci.time, "monotonic", side_effect=[0, 11]):
            with self.assertRaisesRegex(AssertionError, "重载超时"):
                self.reload([(10, {"redirect": 0}), (20, {"redirect": 1})])

    def test_exit_alone_does_not_prove_new_worker_or_expected_state(self):
        def statuses():
            yield 10, {"redirect": 1}
            self.exited.touch()
            yield 10, {"redirect": 1}
            yield 20, {"redirect": 0}
            yield 30, {"redirect": 1}

        self.assertEqual(self.reload(statuses()), 30)

    def test_wrong_response_or_wrong_worker_fails_without_retry(self):
        for code, pid in [(200, "20"), (403, "10"), (403, None)]:
            with (
                self.subTest(code=code, pid=pid),
                patch.object(mode_ci, "request", return_value=(code, b"", pid)) as send,
            ):
                with self.assertRaisesRegex(AssertionError, "预期 HTTP 403"):
                    mode_ci.check_response(8080, "/", 403, 20)
                send.assert_called_once_with(8080, "/")
