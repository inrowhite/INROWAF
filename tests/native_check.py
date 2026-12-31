"""Test-only configuration inside ci_engine temporary instances."""
import json
import os
from pathlib import Path
import runpy
import ci_engine
from mode_ci import request

original = ci_engine.prepare


def select_library(path="", expect=False):
    def prepare(folder, *args, **kwargs):
        original(folder, *args, **kwargs)
        config = folder / "waf/config.lua"
        marker = "native_scan_library = false,"
        text = config.read_text("utf-8")
        if path:
            assert text.count(marker) == 1
            config.write_text(text.replace(marker, "native_scan_library = " + json.dumps(path) + ","), "utf-8")
        # Check the live compiled tables, not merely successful dynamic linking.
        init = folder / "waf/init.lua"
        with init.open("a",encoding="utf-8") as f:
            f.write("""
if ok then
    local sets = core.rule_sets()
    local expect = %s
    for _, key in ipairs({"url","args","cookie","user-agent"}) do
        local f = sets[key].filter
        if f and f.short then assert((type(f.short.native)=="function")==expect, key) end
        if f and f.long and f.short then assert((type(f.long.native)=="function")==expect, key) end
    end
end
""" % ("true" if expect else "false"))
    ci_engine.prepare = prepare if path or expect else original


def verify(expected):
    def route(folder):
        path=folder/"nginx.conf"
        marker="        location / {"
        path.write_text(path.read_text("utf-8").replace(marker, """
        location = /native-state {
            set $waf_skip_all 1;
            content_by_lua_block {
                local set = require("lib.core").rule_sets().args
                local scan = set.filter.long.native
                if scan then
                    assert(scan(string.rep("a",4096)) == 0)
                    assert(scan("a"..string.char(0)) == 1)
                end
                ngx.say(scan and "on" or "off")
            }
        }
""" + marker), "utf-8")
    with ci_engine.instance(configure=route) as (_,port,_):
        status, body, _ = request(port, "/native-state")
        assert status == 200 and body.strip() == expected


if __name__ == "__main__":
    lib = Path(os.environ["SCAN_LIB"]).resolve(strict=True).as_posix()
    select_library()
    verify(b"off")
    select_library(lib+".absent")
    verify(b"off")
    if os.getenv("BAD_SCAN_LIB"):
        select_library(Path(os.environ["BAD_SCAN_LIB"]).resolve(strict=True).as_posix())
        verify(b"off")
        print("PASS incompatible ABI")
    select_library(lib, True)
    verify(b"on")
    ci_engine.main()
    for script in ("rule_parity.py", "mode_ci.py"):
        runpy.run_path(str(ci_engine.ROOT/"tests"/script),run_name="__main__")
    select_library()
    verify(b"off")
    print("PASS off / missing / active / rollback")
