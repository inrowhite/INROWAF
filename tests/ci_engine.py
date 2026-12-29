"""在独立临时目录启动仅监听本机的 OpenResty，不复用真实凭据或外部服务。"""
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
NGINX = Path(os.environ.get("NGINX_BIN", "/usr/local/openresty/nginx/sbin/nginx")).resolve()
LUALIB = Path(os.environ.get("WAF_LUALIB", NGINX.parent / "lualib" if os.name == "nt"
                             else "/usr/local/openresty/lualib"))


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def hash8(text):
    value = 5381
    for byte in text.encode():
        value = (value * 33 + byte) % 2147483647
    return "%08x" % value


def prepare(folder, port, password, settings, source, stats=True, redis=False):
    for name in ("logs/waf", "upload", "html", "temp"):
        (folder / name).mkdir(parents=True)
    waf = folder / "waf"
    shutil.copytree(source / "waf", waf, ignore=shutil.ignore_patterns(
        "*.htpasswd", "*.pass", "*.bak", "*.lock", "ipblacklist", "ban_reasons.json", "settings.conf"))
    (waf / "wafconf/ipblacklist").touch()
    prefix = folder.as_posix()
    config = waf / "config.lua"
    config.write_text(config.read_text("utf-8").replace("/etc/nginx/conf/waf/", prefix + "/waf/")
                      .replace("/var/log/nginx/waf", prefix + "/logs/waf")
                      .replace("/export/share/upload", prefix + "/upload"), "utf-8")
    if redis:
        text = config.read_text("utf-8")
        marker = 'redis_cache_ttl = 5,'
        if marker not in text:
            raise RuntimeError("config template changed")
        config.write_text(text.replace(marker, 'redis_cache_ttl = 1,'), "utf-8")
    # 只隔离测试间的累计自动封禁，不修改检测规则或正文上限。
    (waf / "wafconf/settings.conf").write_text("ipBlackrate=1000/60\n" + settings, "utf-8")
    rule = "select.+(from|limit)"
    rid = hash8("args\n" + rule) + hash8(rule + "\nargs")
    (waf / "wafconf/ruleallowlist").write_text(rid + "|args|/exception/search\n", "utf-8")
    hashed = subprocess.check_output(["openssl", "passwd", "-apr1", "-stdin"],
                                     input=(password + "\n").encode()).strip()
    (waf / "admin.htpasswd").write_bytes(b"admin:" + hashed + b"\n")

    template = (ROOT / "tests/ci-nginx.conf").read_text("utf-8")
    production = (ROOT / "nginx.conf").read_text("utf-8")
    redis_env = re.findall(r"^env WAF_REDIS_[A-Z_]+;", production, re.M)
    template = "\n".join(redis_env) + "\n" + template
    limits = production[production.index("    map $request_method $waf_admin_write_key"):
                        production.index("    limit_req_status 429;") + len("    limit_req_status 429;")]
    start = production.index("        location = /waf-admin/api {")
    admin = production[start:production.index("\n    }", start)]
    monitoring = production[production.index("        location = /waf-status {"):start]
    logging = production[production.index("    map $request_uri $waf_log_path"):
                         production.index("    access_log /var/log/nginx/access.log")]
    template = template.replace("__STATUS_LOCATIONS__", monitoring).replace("__LOG_FORMAT__", logging)
    template = template.replace("__ADMIN_LIMITS__", limits).replace("__ADMIN_LOCATIONS__", admin)
    template = template.replace("/etc/nginx/conf/waf/", "__PREFIX__/waf/")
    template = template.replace("__PREFIX__", prefix).replace("__PORT__", str(port))
    template = template.replace("__LUALIB__", LUALIB.resolve().as_posix() + "/?.lua;" if LUALIB.is_dir() else "")
    if not stats:
        template = re.sub(r"^\s*lua_shared_dict waf_stats .*?;", "", template, flags=re.M)
    (folder / "nginx.conf").write_text(template, "utf-8")
    subprocess.run([sys.executable, ROOT / "deploy/check-config.py", folder / "nginx.conf"],
                   check=True, stdout=sys.stderr)


def get_status(port):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        client.request("GET", "/waf-status")
        response = client.getresponse()
        if response.status != 200:
            raise RuntimeError(f"status HTTP {response.status}")
        return json.loads(response.read())
    finally:
        client.close()


@contextmanager
def instance(settings="", source=ROOT, stats=True, redis_port=None, redis_key=None, redis_secret=None,
             *, configure=None, probe=get_status):
    parent = os.environ.get("CI_PREFIX")
    if parent:
        Path(parent).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="waf-ci-", dir=parent) as directory:
        folder = Path(directory).resolve()
        if re.search(r'[\s;"$#{}]', folder.as_posix()):
            raise ValueError("请将 CI_PREFIX 指向不含空白和配置特殊字符的临时目录")
        port = int(os.getenv("WAF_TEST_PORT") or free_port())
        password = secrets.token_hex(24)
        prepare(folder, port, password, settings, source, stats, redis_port is not None)
        if configure is not None:
            configure(folder)
        cmd = [str(NGINX), "-p", folder.as_posix() + "/", "-c", "nginx.conf"]
        env = {k: v for k, v in os.environ.items() if not k.startswith("WAF_")}
        if redis_port is not None:
            env.update(WAF_REDIS_HOST="127.0.0.1", WAF_REDIS_PORT=str(int(redis_port)),
                       WAF_REDIS_KEY=redis_key, WAF_REDIS_PASSWORD=redis_secret)
        proc = None
        try:
            subprocess.run(cmd + ["-t"], cwd=folder, env=env, check=True)
            proc = subprocess.Popen(cmd, cwd=folder, env=env)
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError("OpenResty exited during startup")
                if (folder / "nginx.pid").is_file():
                    try:
                        probe(port)
                        break
                    except (OSError, http.client.HTTPException):
                        pass
                time.sleep(.1)
            else:
                raise RuntimeError("OpenResty startup timeout")
            env.update(WAF_URL=f"http://127.0.0.1:{port}", WAF_ADMIN_USER="admin",
                       WAF_ADMIN_PASS=password, WAF_CI_DIR=str(folder),
                       WAF_CI_READONLY="0", NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
            yield proc, port, env
            errors = (folder / "logs/error.log").read_text("utf-8", errors="replace")
            if "lua entry thread aborted" in errors or "[alert]" in errors or "[emerg]" in errors:
                raise RuntimeError("OpenResty runtime error in test log")
        except Exception:
            error = folder / "logs/error.log"
            if error.exists():
                print(error.read_text("utf-8", errors="replace")[-2400:], file=sys.stderr)
            raise
        finally:
            if proc and proc.poll() is None:
                subprocess.run(cmd + ["-s", "quit"], cwd=folder, env=env, timeout=10)
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    proc.wait(5)


def main():
    with instance() as (_, _, env):
        subprocess.run([sys.executable, ROOT / "tests/integration.py"], cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
