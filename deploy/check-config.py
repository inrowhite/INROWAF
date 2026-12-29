#!/usr/bin/env python3
"""检查 access 阶段 WAF 可能覆盖不到的 Nginx location。"""

import argparse
import os
import subprocess
import sys


def tokenize(text):
    tokens = []
    line = 1
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            if c == "\n":
                line += 1
            i += 1
            continue
        if c == "#":
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if c in "{};":
            tokens.append((c, line))
            i += 1
            continue
        start_line = line
        if c in "'\"":
            quote = c
            i += 1
            value = []
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    value.append(text[i + 1])
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                if c == "\n":
                    line += 1
                value.append(c)
                i += 1
            tokens.append(("".join(value), start_line))
            continue

        value = []
        while i < n and not text[i].isspace() and text[i] not in "{};#":
            if text[i] == "\\" and i + 1 < n:
                value.append(text[i + 1])
                i += 2
            else:
                value.append(text[i])
                i += 1
        tokens.append(("".join(value), start_line))
    return tokens


def parse_nodes(tokens):
    def parse_block(pos, nested):
        nodes = []
        words = []
        start_line = tokens[pos][1] if pos < len(tokens) else 1
        while pos < len(tokens):
            value, line = tokens[pos]
            if value == "}" and nested:
                return nodes, pos + 1
            if value in ("{", ";"):
                if words:
                    node = {
                        "name": words[0],
                        "args": words[1:],
                        "line": start_line,
                        "children": [],
                    }
                    pos += 1
                    if value == "{":
                        node["children"], pos = parse_block(pos, True)
                    nodes.append(node)
                    words = []
                else:
                    pos += 1
                start_line = tokens[pos][1] if pos < len(tokens) else line
                continue
            if not words:
                start_line = line
            words.append(value)
            pos += 1
        return nodes, pos

    return parse_block(0, False)[0]


def is_lua_block(node):
    return node["name"].endswith("_by_lua_block")


def walk(nodes):
    for node in nodes:
        yield node
        if not is_lua_block(node):
            for child in walk(node["children"]):
                yield child


def skip_all(node):
    for child in node["children"]:
        if child["name"] == "set" and child["args"][:2] == ["$waf_skip_all", "1"]:
            return True
    return False


def early_exits(node):
    for child in node["children"]:
        if child["name"] == "location" or is_lua_block(child):
            continue
        if child["name"] == "return":
            yield child, "return"
        elif child["name"] == "rewrite" and child["args"] and child["args"][-1] == "last":
            yield child, "rewrite ... last"
        for found in early_exits(child):
            yield found


def check_text(text):
    nodes = parse_nodes(tokenize(text))
    all_nodes = list(walk(nodes))
    warnings = []
    if not any(n["name"] in ("access_by_lua_file", "access_by_lua_block") for n in all_nodes):
        warnings.append("未找到 access_by_lua_file/access_by_lua_block，WAF 检测入口未配置")

    def visit(items, inherited_skip=False):
        for node in items:
            if is_lua_block(node):
                continue
            skipped = inherited_skip or skip_all(node)
            if node["name"] == "location" and not skipped:
                label = " ".join(node["args"])
                for found, kind in early_exits(node):
                    warnings.append(
                        "第 %d 行 location %s 内的 %s 可能跳过 access 阶段；"
                        "确认无需检测时设置 $waf_skip_all 1"
                        % (found["line"], label, kind)
                    )
            visit(node["children"], skipped)

    visit(nodes)
    return warnings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", help="nginx.conf 路径；- 从 stdin 读取；缺省执行 nginx -T")
    args = parser.parse_args()
    try:
        if args.path == "-":
            text = sys.stdin.read()
        elif args.path:
            with open(args.path, "r", encoding="utf-8") as handle:
                text = handle.read()
        else:
            result = subprocess.run(
                [os.environ.get("NGINX_BIN", "nginx"), "-T"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
            )
            if result.returncode != 0:
                sys.stderr.write(result.stdout)
                return 2
            text = result.stdout
    except (OSError, UnicodeError) as exc:
        sys.stderr.write("读取 Nginx 配置失败: %s\n" % exc)
        return 2

    warnings = check_text(text)
    for warning in warnings:
        sys.stderr.write("!! %s\n" % warning)
    if warnings:
        return 1
    print("Nginx WAF 接入检查通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
