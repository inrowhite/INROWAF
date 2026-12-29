"""Run parity assertions with real PCRE on an isolated loopback server."""
import http.client
import shutil

from ci_engine import ROOT, hash8, instance
from mode_ci import request


def configure(folder):
    rules = folder / "waf/wafconf"
    pattern, = (s.strip() for s in (rules / "user-agent").read_text("utf-8").splitlines()
                if s.strip() and not s.strip().startswith("#"))
    rid = hash8("user-agent\n" + pattern) + hash8(pattern + "\nuser-agent")
    with (rules / "ruleallowlist").open("a", encoding="utf-8") as file:
        file.write(f"{rid}|user-agent|/ua-exception\n")
    path = folder / "nginx.conf"
    cfg = path.read_text("utf-8")
    shutil.copyfile(ROOT / "tests/rule-parity.lua", folder / "parity.lua")
    marker = "        location / {"
    if cfg.count(marker) != 1:
        raise RuntimeError("missing CI application location")
    route = """
        location = /test-parity {
            set $waf_skip_all 1;
            content_by_lua_file %s/parity.lua;
        }
""" % folder.as_posix()
    path.write_text(cfg.replace(marker, route + marker), "utf-8")


def check_ua(port, path, value, expected):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        client.request("GET", path, headers={"User-Agent": value})
        response = client.getresponse()
        response.read()
        if response.status != expected:
            raise RuntimeError(f"UA parity failed on {path}: {response.status}, expected {expected}")
    finally:
        client.close()


if __name__ == "__main__":
    with instance(configure=configure) as (_, port, _):
        code, data, _ = request(port, "/test-parity")
        if code != 200 or not data.startswith(b"OK "):
            raise RuntimeError(f"PCRE parity failed, HTTP {code}")
        print("PCRE parity checks", int(data.split()[1]))
        check_ua(port, "/echo", "HTTrack", 403)
        check_ua(port, "/ua-exception", "HTTrack", 200)
        check_ua(port, "/ua-exception", "HTTrack java.lang", 403)
        check_ua(port, "/ua-exception", "HTTrack %256aava.lang", 403)
    with instance(settings="HeaderMatch=off\n") as (_, port, _):
        check_ua(port, "/echo", "HTTrack", 403)
        check_ua(port, "/echo", "java.lang", 200)
    print("UA HTTP parity checks", 6)
