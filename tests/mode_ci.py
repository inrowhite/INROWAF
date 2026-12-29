"""在本轮实例重载前后核对实际响应、拦截量、攻击日志、状态端点及看板。"""
from base64 import b64encode
import http.client
import json
from pathlib import Path
import subprocess
import time

from ci_engine import get_status, instance
from integration import DENY_CASES


def request(port, path, env=None):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    headers = {}
    if env:
        credentials = env["WAF_ADMIN_USER"] + ":" + env["WAF_ADMIN_PASS"]
        headers["Authorization"] = "Basic " + b64encode(credentials.encode()).decode()
    try:
        client.request("GET", path, headers=headers)
        response = client.getresponse()
        return response.status, response.read()
    finally:
        client.close()


def dashboard(port, env):
    code, data = request(port, "/waf-admin/api?action=dashboard&window=1h", env)
    assert code == 200 and json.loads(data)["ok"]
    return json.loads(data)


def reload_until(proc, port, env, expected):
    subprocess.run(proc.args + ["-s", "reload"], cwd=env["WAF_CI_DIR"], env=env,
                   check=True, timeout=10)
    for _ in range(100):
        time.sleep(.1)
        s = get_status(port)
        if all(s[k] == v for k, v in expected.items()):
            return
    raise AssertionError(f"重载未生效 {expected}，最后读到 {s}")


def main():
    with instance() as (proc, port, env):
        root = Path(env["WAF_CI_DIR"])
        rules = root / "waf/wafconf"
        args = rules / "args"
        original = args.read_bytes()
        args.write_bytes(original + b"\n(\n")
        reload_until(proc, port, env, {"degraded": 1})
        assert dashboard(port, env)["waf"]["degraded"]
        args.write_bytes(original)
        log = root / "logs/waf/attack.log"
        for enabled, redirect, logging in [(0, 1, 1), (1, 0, 1), (1, 0, 0), (1, 1, 1)]:
            states = {"enabled": enabled, "redirect": redirect, "attacklog": logging}
            keys = ("WafEnable", "Redirect", "attacklog")
            settings = "".join(f"{k}={'on' if v else 'off'}\n" for k, v in zip(keys, states.values()))
            (rules / "settings.conf").write_text(settings + "log_flush_interval=1\n", "utf-8")
            reload_until(proc, port, env, dict(states, ready=1, degraded=0))
            before = dashboard(port, env)
            assert all(before["waf"][k] == bool(v) for k, v in states.items())
            metrics = request(port, "/waf-metrics")[1].decode().splitlines()
            assert all(f"waf_{k} {v}" in metrics for k, v in states.items())
            lines = len(log.read_bytes().splitlines()) if log.exists() else 0
            _, method, path, _, _, code = DENY_CASES[0]
            assert method == "GET" and code == 403
            block = enabled and redirect
            assert request(port, path)[0] == (code if block else 200)
            time.sleep(1.4)
            after = dashboard(port, env)
            assert after["traffic"]["blocked"] - before["traffic"]["blocked"] == block
            current = len(log.read_bytes().splitlines()) if log.exists() else 0
            assert current - lines == (enabled and logging)
            assert get_status(port)["regex_errors"] == 0
            print("[ OK ] 重载及处置", states)
    with instance(stats=False) as (proc, port, env):
        state = dashboard(port, env)
        assert not state["traffic"]["available"] and not state["log"]["available"]
        status = get_status(port)
        assert status["ready"] == 1 and status["stats_available"] == 0
        assert "waf_stats_available 0" in request(port, "/waf-metrics")[1].decode().splitlines()
        print("[ OK ] 未配置统计或日志尚不可读时看板标记不可用")
        root = Path(env["WAF_CI_DIR"])
        config = root / "waf/config.lua"
        original = config.read_text("utf-8")
        config.write_text(original.replace("/logs/waf\"", "/logs/missing-dir\""), "utf-8")
        reload_until(proc, port, env, {"log_disabled": 1})
        assert dashboard(port, env)["waf"]["log"]["disabled"]
        config.write_text(original, "utf-8")
        nginx = root / "nginx.conf"
        text = nginx.read_text("utf-8")
        nginx.write_text(text.replace("lua_shared_dict iplimit ", "lua_shared_dict unused_limit "), "utf-8")
        reload_until(proc, port, env, {"ready": 0})
        assert not dashboard(port, env)["waf"]["ready"]
        nginx.write_text(text, "utf-8")
        reload_until(proc, port, env, {"ready": 1, "log_disabled": 0})
        print("[ OK ] 日志目录不可写、引擎未就绪及恢复")


if __name__ == "__main__":
    main()
