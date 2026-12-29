"""Run parity assertions with real PCRE on an isolated loopback server."""
import shutil

from ci_engine import ROOT, instance
from mode_ci import request


def configure(folder):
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


if __name__ == "__main__":
    with instance(configure=configure) as (_, port, _):
        code, data, _ = request(port, "/test-parity")
        if code != 200 or not data.startswith(b"OK "):
            raise RuntimeError(f"PCRE parity failed, HTTP {code}")
        print("PCRE parity checks", int(data.split()[1]))
