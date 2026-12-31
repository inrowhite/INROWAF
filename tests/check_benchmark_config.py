"""Accept exactly the inline-to-file metrics move when comparing old templates."""
from pathlib import Path
import sys
import textwrap


def expanded(folder):
    cfg = (folder / "nginx.conf").read_text("utf-8")
    marker = "            content_by_lua_file /etc/nginx/conf/waf/metrics.lua;"
    if marker in cfg:
        code = (folder / "waf/metrics.lua").read_text("utf-8")
        return cfg.replace(marker, "            content_by_lua_block {\n" +
                           textwrap.indent(code, " "*16) + "            }")
    return cfg


def validate_config(old, new):
    if expanded(old) != expanded(new):
        raise ValueError("nginx.conf differs beyond verbatim metrics extraction")


if __name__ == "__main__":
    validate_config(Path(sys.argv[1]), Path(sys.argv[2]))
