"""Supplementary normal traffic. Reuse bench_compare's full protocol and checks."""
import json
from pathlib import Path
import sys

import bench_compare as bench

CASES = ("multilingual_json", "complex_cookie", "candidate_text", "mixed")
GET = bench.message("get")
QUERY = bench.message("query")


def post(content_type, body):
    headers = f"Content-Type: {content_type}\r\nContent-Length: {len(body)}\r\n\r\n"
    return GET.replace(b"GET ", b"POST ", 1)[:-2] + headers.encode("ascii") + body


def message(case):
    if case == "multilingual_json":
        order = {"locale": "zh-CN", "currency": "EUR", "items": [
            {"title": name, "quantity": i + 1, "gift": i % 2 == 0}
            for i, name in enumerate(["城市地图", "雪の旅", "Café de nuit", "مكتبة"])
        ], "备注": '请在门口签收。\nLeave at "Reception" \\ 受付まで。' * 32}
        body = json.dumps(order, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return post("application/json", body)
    if case == "complex_cookie":
        cart = ".".join(f"BK{i:04d}-v{i % 7}" for i in range(100))
        value = ("theme=light; lang=zh-CN; return=%252Forders%253Fpage%253D2; "
                 "city=%E6%9D%B1%E4%BA%AC; groups=reader%2Cmember; cart=" + cart)
        return GET[:-2] + b"Cookie: " + value.encode("ascii") + b"\r\n\r\n"
    if case == "candidate_text":
        # Normal prose containing prefilter tokens, without a matching rule.
        body = b"Please select your travel dates. " + (
            b"The morning train stops in York and Leeds. Group tickets are available online. " * 64)
        return post("text/plain", body[:4096])
    if case == "mixed":
        # Five frames divide both 125 warmups and 2,500 timed requests per connection.
        query = QUERY[:-2] + (b"Referer: https://example.org/books\r\nOrigin: https://example.org\r\n"
                              b"X-Requested-With: XMLHttpRequest\r\nX-Forwarded-For: 192.0.2.7\r\n\r\n")
        frames = [GET, query, *(message(name) for name in CASES[:-1])]
        if any(b"\0" in frame for frame in frames):
            raise ValueError("NUL is reserved for frame boundaries")
        return b"\0".join(frames)
    raise ValueError(case)


def client_source(source):
    """Generate a build-only variant. Keep the barrier, timer, checks and metrics intact."""
    loop = "for i := 0; i < conns; i++ {"
    for old, new in (
        ('"bufio"', '"bufio"\n\t"bytes"'),
        (loop, "frames := bytes.Split(request, []byte{0})\n\t" + loop + "\n\t\toffset := i"),
        ("conn.Write(request)", "conn.Write(frames[(offset+warm+j)%len(frames)])"),
    ):
        if source.count(old) != 1:
            raise RuntimeError(f"review updated bench_client.go near {old!r}")
        source = source.replace(old, new)
    return source


if __name__ == "__main__":
    if sys.argv[1:] == ["--client-source"]:
        sys.stdout.write(client_source(Path(__file__).with_name("bench_client.go").read_text("utf-8")))
    else:
        bench.CASES, bench.message = CASES, message
        bench.main()
