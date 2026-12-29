"""在两份临时目录内验证 OpenResty 与 Redis 的实际同步及失效恢复。"""
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

from ci_engine import free_port, instance


@contextmanager
def isolated_redis():
    # 仅被测 WAF 使用回环 TCP。所有写操作经本次子进程的私有 Unix 套接字执行。
    with tempfile.TemporaryDirectory(prefix="waf-redis-") as folder:
        port = free_port()
        path = Path(folder) / "ci.sock"
        secret = secrets.token_hex(24)
        conf = Path(folder) / "redis-ci.conf"
        conf.write_text("requirepass " + secret + "\nmaxclients 32\n", "ascii")
        command = ["redis-server", conf.name, "--bind", "127.0.0.1", "--port", str(port),
                   "--protected-mode", "yes", "--unixsocket", path.name, "--unixsocketperm", "600",
                   "--dir", ".", "--daemonize", "no", "--save", "", "--appendonly", "no"]
        env = {k: v for k, v in os.environ.items() if not k.startswith("REDIS")}
        proc = subprocess.Popen(command, cwd=folder, env=env)
        try:
            def cli(expected, *args):
                if proc.poll() is not None:
                    raise RuntimeError("测试 Redis 意外退出")
                reply = subprocess.check_output(["redis-cli", "--raw", "-s", path.name, *args],
                                                cwd=folder, env=dict(env, REDISCLI_AUTH=secret),
                                                text=True, timeout=4).strip()
                if reply != expected:
                    raise AssertionError(f"{args[0]} 返回 {reply!r}，预期 {expected!r}")

            for _ in range(100):
                if proc.poll() is not None or path.exists():
                    break
                time.sleep(.05)
            cli("PONG", "PING")
            yield port, cli, secret
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def lookup(port, ip):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        client.request("GET", "/test-list?ip=" + ip)
        response = client.getresponse()
        if response.status != 200:
            raise RuntimeError(f"查询测试名单 HTTP {response.status}")
        return json.loads(response.read())
    finally:
        client.close()


def regression(port, cli, key):
    exact, network, peer = "192.0.2.14", "198.51.100.0/24", "198.51.100.17"

    def wait(label, condition, timeout=8):
        deadline = time.monotonic() + timeout
        while True:
            result = lookup(port, peer)
            stats = result["stats"]
            if condition(result["hit"], stats):
                return stats
            if time.monotonic() >= deadline:
                raise AssertionError(f"{label} 超时，最后状态 {result}")
            time.sleep(.25)

    def check_hits(expected):
        for address in (exact, peer):
            result = lookup(port, address)
            if result["hit"] != expected or (expected and result.get("source") != "redis"):
                raise AssertionError(f"{address} 命中状态不符 {result}")

    # 超过 SSCAN COUNT 2000，覆盖多个批次和清空时的逐地址过期。
    members = [f"198.18.{i // 256}.{i % 256}" for i in range(2304)]
    for start in range(0, len(members), 192):
        batch = members[start:start + 192]
        cli(str(len(batch)), "SADD", key, *batch)
    cli("2", "SADD", key, exact, network)
    first = wait("载入", lambda hit, s: hit and s["redis_enabled"] and s["redis_last_success"] > 0
                 and s["rdb_entries"] == len(members) + 2 and not s["rdb_entries_partial"], timeout=12)
    check_hits(True)
    assert all(lookup(port, ip)["source"] == "redis" for ip in (members[0], members[-1]))
    assert first["redis_sync_errors"] == 0 and not lookup(port, "203.0.113.20")["hit"]

    # 故意切换测试键类型，让真实 SSCAN 返回 WRONGTYPE。保留上次结果直到缓存过期。
    cli("OK", "SET", key, "not-a-set")
    failed = wait("同步报错", lambda _, s: s.get("redis_last_error") == "sscan"
                  and s["redis_sync_errors"] > 0)
    check_hits(True)
    expired = wait("缓存过期", lambda hit, s: not hit and s["rdb_entries"] == 0, timeout=18)
    check_hits(False)
    assert not any(lookup(port, ip)["hit"] for ip in (members[0], members[-1]))
    assert expired["redis_last_success"] == failed["redis_last_success"]
    assert expired["redis_sync_errors"] > failed["redis_sync_errors"]

    cli("1", "DEL", key)
    cli("2", "SADD", key, exact, network)
    recovered = wait("自动恢复", lambda hit, s: hit and not s.get("redis_last_error")
                     and s["redis_last_success"] > expired["redis_last_success"] and s["rdb_entries"] == 2)
    check_hits(True)
    assert recovered["redis_sync_errors"] >= expired["redis_sync_errors"]
    cli("1", "DEL", key)
    wait("清空网段", lambda hit, s: not hit and s["rdb_entries"] == 1)
    assert lookup(port, exact)["hit"]  # 精确地址仍按自身 TTL 淘汰


def main():
    key = "waf_ci_" + secrets.token_hex(12)
    with isolated_redis() as (redis_port, cli, secret):
        with instance(redis_port=redis_port, redis_key=key, redis_secret=secret) as (_, port, _):
            regression(port, cli, key)
    print("OK   Redis 2306 条名单同步、故障、过期及恢复")


if __name__ == "__main__":
    main()
