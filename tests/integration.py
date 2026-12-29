#!/usr/bin/env python3
"""仅用于隔离实例的拦截和放行回归。请从项目根目录运行 python3 tests/ci_engine.py。

启动器创建临时目录和凭据，显式设置 WAF_CI_READONLY=0，完成管理写入和上传测试。
单独执行本文件默认跳过部分写入检查，仍会产生请求、日志和封禁。请勿用于生产实例。
设置 WAF_CI_DIR 时任何跳过项都会使回归失败。放行用例在前，以避免自动封禁干扰。
"""
import base64
import collections
import http.client
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import types
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("WAF_URL", "http://127.0.0.1:8080").rstrip("/")
ADMIN_USER = os.environ.get("WAF_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("WAF_ADMIN_PASS", "")
CI_DIR = Path(os.environ["WAF_CI_DIR"]) if os.environ.get("WAF_CI_DIR") else None
READONLY = os.environ.get("WAF_CI_READONLY", "1") != "0"
RULE_DIR = Path(__file__).resolve().parents[1] / "waf" / "wafconf"
RULE_FIELDS = {"url": "url", "args": "args", "cookie": "cookie", "ua": "user-agent"}


def transport_error(exc):
    # 只有连接在响应前被对端关闭才与 Nginx 的 444 相符。超时、拒绝连接等单独报错。
    cause = getattr(exc, "reason", exc)
    if isinstance(cause, http.client.RemoteDisconnected):
        return 444, b""
    print("[NET ]", type(cause).__name__)
    return 0, b""


def request(method, path, headers=None, body=None, auth=False, timeout=5, response_headers=None):
    # urllib 不接受 URL 里的空格，测试用例里保留可读写法，这里统一编码
    url = BASE + path.replace(" ", "%20")
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = body.encode() if isinstance(body, str) else body
    if auth:
        token = base64.b64encode(("%s:%s" % (ADMIN_USER, ADMIN_PASS)).encode()).decode()
        hdrs["Authorization"] = "Basic " + token

    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            if response_headers is not None:
                response_headers.update((k.lower(), v) for k, v in r.headers.items())
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (OSError, http.client.HTTPException) as exc:
        return transport_error(exc)


def multipart(values):
    boundary = "waf-integration-boundary"
    chunks = []
    for i, value in enumerate(values):
        chunks.append(
            "--%s\r\nContent-Disposition: form-data; name=\"f%d\"\r\n\r\n%s\r\n"
            % (boundary, i, value)
        )
    chunks.append("--%s--\r\n" % boundary)
    return "".join(chunks), {"Content-Type": "multipart/form-data; boundary=" + boundary}


MP_MAX_OK, MP_MAX_HEADERS = multipart(["normal"] * 64)
MP_TOO_MANY, _ = multipart(["normal"] * 64 + ["select 1"])
MP_LONG, _ = multipart(["a" * 5000 + " select * from users"])
MP_ENCODED, _ = multipart(["%2573elect%2520%252A%2520%2566rom%2520users"])
MP_LF_HEADERS = {"Content-Type": "multipart/form-data; boundary=waf-integration-boundary"}
MP_LF_OK = ("--waf-integration-boundary\n"
            "Content-Disposition: form-data; name=\"note\"\n\n"
            "normal note\n--waf-integration-boundary--\n")
MP_LF_ATTACK = ("--waf-integration-boundary\n"
                "Content-Disposition: form-data; name=\"note\"\n\n"
                "1 union select 1,2\n--waf-integration-boundary--\n")
MP_PADDING_OK = ("--waf-integration-boundary \t\r\n"
                 "Content-Disposition: form-data; name=\"note\"\r\n\r\n"
                 "normal note\r\n--waf-integration-boundary-- \t\r\n")


def upload_files(files):
    boundary = "waf-upload-boundary"
    chunks = []
    for filename, content in files:
        chunks.append(
            "--%s\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"%s\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n%s\r\n"
            % (boundary, filename, content)
        )
    chunks.append("--%s--\r\n" % boundary)
    return "".join(chunks), {"Content-Type": "multipart/form-data; boundary=" + boundary}


def upload_file(filename, content="test"):
    return upload_files([(filename, content)])


def chunked_post(path, ctype, data, timeout=5, method="POST"):
    """用 Transfer-Encoding: chunked 发送正文，模拟不带 Content-Length 的分块请求。"""
    host = urllib.parse.urlparse(BASE).hostname
    port = urllib.parse.urlparse(BASE).port or 80
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.putrequest(method, path)
        conn.putheader("Content-Type", ctype)
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()
        for i in range(0, len(data), 4096):
            chunk = data[i:i + 4096]
            conn.send(("%X\r\n" % len(chunk)).encode() + chunk + b"\r\n")
        conn.send(b"0\r\n\r\n")
        resp = conn.getresponse()
        return resp.status, resp.read()
    except (OSError, http.client.HTTPException) as exc:
        return transport_error(exc)
    finally:
        conn.close()


def post_no_content_type(path, data, timeout=5):
    """发送带正文但不带 Content-Type 的 POST（urllib 会自动补，这里绕过它）。"""
    p = urllib.parse.urlparse(BASE)
    conn = http.client.HTTPConnection(p.hostname, p.port or 80, timeout=timeout)
    try:
        conn.putrequest("POST", path)
        conn.putheader("Content-Length", str(len(data)))
        conn.endheaders()
        conn.send(data)
        resp = conn.getresponse()
        return resp.status, resp.read()
    except (OSError, http.client.HTTPException) as exc:
        return transport_error(exc)
    finally:
        conn.close()


ALLOW_CASES = [
    ("正常请求放行", "GET", "/", {}, None, 200),
    ("普通参数放行", "GET", "/?a=1&b=hello", {}, None, 200),
    ("英文 having 不误杀", "GET", "/?q=having%20a%20good%20time", {}, None, 200),
    ("中文路径不误杀", "GET", "/%E4%B8%AD%E6%96%87", {}, None, 404),
    ("POST 正常表单", "POST", "/echo",
     {"Content-Type": "application/x-www-form-urlencoded"}, "q=hello&n=1", 200),
    ("POST 正常 JSON 后缀类型", "POST", "/echo",
     {"Content-Type": "application/problem+json"}, '{"message":"hello"}', 200),
    ("POST 普通文本", "POST", "/echo",
     {"Content-Type": "text/plain"}, "hello world", 200),
    ("POST 明显二进制不误伤", "POST", "/echo",
     {"Content-Type": "application/octet-stream"}, b"\x00\x01\x02select * from users\x00", 200),
    ("multipart LF-only 正常请求", "POST", "/echo", MP_LF_HEADERS, MP_LF_OK, 200),
    ("multipart 定界符填充", "POST", "/echo", MP_LF_HEADERS, MP_PADDING_OK, 200),
    ("普通固定请求头不误伤", "GET", "/", {
        "Referer": "https://example.test/select.html",
        "X-Api-Key": "sample",
        "X-Forwarded-For": "203.0.113.10",
    }, None, 200),
    ("multipart 恰好 64 个 part", "POST", "/echo", MP_MAX_HEADERS, MP_MAX_OK, 200),
    # 反向回归：长空白本身不是攻击特征，不能被 XSS 规则连带误杀
    ("长空白普通参数不误杀", "GET", "/?q=hello" + " " * 1000 + "world", {}, None, 200),
    # 反向回归：正文里出现 alert 单词 + 后文括号，不能被 XSS 规则误杀
    ("alert 普通文案不误杀", "GET", "/?q=please alert the admin (1) before login", {}, None, 200),
    ("JSON 嵌套正常字段放行", "POST", "/echo", {"Content-Type": "application/json"},
     '{"outer":[{"q":"ordinary text","n":1}],"ok":true}', 200),
    ("规则级例外精确路径", "GET", "/exception/search?q=select%201%20from%20users", {}, None, 200),
]

DENY_CASES = [
    ("路径穿越", "GET", "/?id=../../etc/passwd", {}, None, 403),
    ("GET 请求体注入", "GET", "/", {"Content-Type": "text/plain"}, "1 union select 1,2", 403),
    ("OPTIONS 请求体注入", "OPTIONS", "/", {"Content-Type": "application/json"},
     '{"q":"1 union select 1,2"}', 403),
    ("DELETE 请求体注入", "DELETE", "/", {"Content-Type": "application/x-www-form-urlencoded"},
     "id=1+or+1=1", 403),
    ("SQL 注入 union", "GET", "/?q=1 union select 1,2", {}, None, 403),
    ("规则例外不扩散到其他路径", "GET", "/exception/other?q=select%201%20from%20users", {}, None, 403),
    ("JSON unicode 转义注入", "POST", "/echo", {"Content-Type": "application/json"},
     '{"outer":[{"q":"\\u0031 \\u0075\\u006e\\u0069\\u006f\\u006e \\u0073\\u0065\\u006c\\u0065\\u0063\\u0074 1,2"}]}', 403),
    ("JSON 对象键转义注入", "POST", "/echo", {"Content-Type": "application/json"},
     '{"\\u0073elect * from users":"safe"}', 403),
    ("JSON 超深嵌套", "POST", "/echo", {"Content-Type": "application/json"},
     "[" * 33 + "1" + "]" * 33, 403),
    ("SQL 布尔盲注使用 + 空格", "GET", "/?id=1+or+1=1", {}, None, 403),
    ("SQL 注入 sleep", "GET", "/?q=sleep(5)", {}, None, 403),
    ("SQL 布尔盲注", "GET", "/?id=1%27%20or%20%271%27=%271", {}, None, 403),
    ("SQL 时间盲注", "GET", "/?id=1%27;%20WAITFOR%20DELAY%20%270:0:5%27--", {}, None, 403),
    ("SQL benchmark", "GET", "/?q=benchmark(1000000,md5(1))", {}, None, 403),
    ("命令执行", "GET", "/?x=phpinfo()", {}, None, 403),
    ("命令注入", "GET", "/?host=127.0.0.1;id", {}, None, 403),
    ("XSS", "GET", "/?x=<script>alert(1)</script>", {}, None, 403),
    ("XSS alert 空白绕过", "GET", "/?x=alert%20(1)", {}, None, 403),
    ("XSS alert 注释绕过", "GET", "/?x=alert/**/(1)", {}, None, 403),
    ("XSS alert 带内容注释", "GET", "/?x=alert/*x*/(1)", {}, None, 403),
    ("XSS alert 注释与空白混合", "GET", "/?x=alert /*doc*/ (1)", {}, None, 403),
    ("XSS alert 多段注释", "GET", "/?x=alert/*a*//*b*/(1)", {}, None, 403),
    ("XSS alert Tab", "GET", "/?x=alert%09(1)", {}, None, 403),
    ("XSS SVG confirm", "GET", "/?x=<svg onload=confirm(1)>", {}, None, 403),
    ("XSS SVG 斜杠与空白", "GET", "/?x=<svg/onload=alert%20(1)>", {}, None, 403),
    ("XSS details ontoggle", "GET", "/?x=<details open ontoggle=alert(1)>", {}, None, 403),
    ("XSS MathML onclick prompt", "GET", "/?x=<math><mtext onclick=prompt(1)>", {}, None, 403),
    ("XSS 事件属性编码", "GET", "/?x=<svg%20onload%3Dconfirm%281%29>", {}, None, 403),
    # 回归：分隔符若写成对空白的嵌套重复（(?:\s|注释)*），长空白会打爆 PCRE 的
    # match limit / recursion limit（Tengine 用 PCRE1，分别是 -8 与 -27），
    # 规则执行失败后被逐条兜底跳过（fail-open），实际表现是放行。
    ("XSS alert 1500 空格", "GET", "/?x=alert" + " " * 1500 + "(1)", {}, None, 403),
    ("XSS alert 多段注释 400 次", "GET", "/?x=alert" + "/**/" * 400 + "(1)", {}, None, 403),
    ("XSS alert 3000 空格正文", "POST", "/echo", {"Content-Type": "text/plain"},
     "alert" + " " * 3000 + "(1)", 403),
    ("XSS alert 3000 Tab 正文", "POST", "/echo", {"Content-Type": "text/plain"},
     "alert" + "\t" * 3000 + "(1)", 403),
    ("XSS alert 3000 空格 Referer", "GET", "/",
     {"Referer": "alert" + " " * 3000 + "(1)"}, None, 403),
    ("XSS alert 3000 空格 Cookie", "GET", "/",
     {"Cookie": "sid=alert" + " " * 3000 + "(1)"}, None, 403),
    ("SSTI", "GET", "/?name=%7B%7B7*7%7D%7D", {}, None, 403),
    ("Spring4Shell", "GET", "/?x=class.module.classLoader.x", {}, None, 403),
    ("Log4Shell", "GET", "/?x=%24%7Bjndi:ldap://x/a%7D", {}, None, 403),
    ("PHP 反序列化", "GET", "/?d=O:8:%22stdClass%22:1:%7B%7D", {}, None, 403),
    ("Java 反序列化", "GET", "/?d=rO0ABXNyAA", {}, None, 403),
    ("LFI wrapper", "GET", "/?f=php://filter/convert.base64-encode/resource=index.php", {}, None, 403),
    ("CRLF 注入", "GET", "/?n=%0d%0aSet-Cookie:admin=1", {}, None, 403),
    ("反斜杠穿越", "GET", "/?p=..%5C..%5Cwindows%5Cwin.ini", {}, None, 403),
    ("敏感文件", "GET", "/?f=/.git/config", {}, None, 403),
    ("敏感路径 .env", "GET", "/.env", {}, None, 403),
    ("管理端点 actuator", "GET", "/actuator/env", {}, None, 403),
    ("二次 URL 编码", "GET", "/?id=%252e%252e%252fetc%252fpasswd", {}, None, 403),
    ("overlong UTF-8 编码", "GET", "/%c0%a1ctuator", {}, None, 403),
    ("overlong UTF-8 大写", "GET", "/%C0%A1ctuator", {}, None, 403),
    ("调试端点 debug", "GET", "/debug", {}, None, 403),
    ("WAF 配置探测", "GET", "/waf-config", {}, None, 403),
    ("WAF API 探测", "GET", "/wafapi", {}, None, 403),
    ("nginx_status 探测", "GET", "/nginx_status", {}, None, 403),
    ("四重编码 SQLi", "GET", "/?x=%25252527%25252520or%252525201%2525253D1", {}, None, 403),
    ("四重编码穿越", "GET", "/?x=%2525252e%2525252e%2525252fetc%2525252fpasswd", {}, None, 403),
    ("五重编码 SQLi", "GET", "/?x=%2525252527%2525252520or%25252525201%252525253D1", {}, None, 403),
    ("扫描器 UA", "GET", "/", {"User-Agent": "sqlmap/1.0"}, None, 403),
    ("扫描器 UA nuclei", "GET", "/", {"User-Agent": "nuclei/3.0"}, None, 403),
    ("UA 通用注入", "GET", "/", {"User-Agent": "1 union select 1,2"}, None, 403),
    ("Referer 通用注入", "GET", "/", {"Referer": "1 union select 1,2"}, None, 403),
    ("Referer 编码注入", "GET", "/", {"Referer": "sleep%285%29"}, None, 403),
    ("Origin 通用注入", "GET", "/", {"Origin": "1 union select 1,2"}, None, 403),
    ("X-Requested-With 通用注入", "GET", "/", {"X-Requested-With": "1 union select 1,2"}, None, 403),
    ("X-Forwarded-Host 通用注入", "GET", "/", {"X-Forwarded-Host": "1 union select 1,2"}, None, 403),
    ("X-Api-Key 通用注入", "GET", "/", {"X-Api-Key": "1 union select 1,2"}, None, 403),
    ("X-Forwarded-For 通用注入", "GET", "/", {"X-Forwarded-For": "1 union select 1,2"}, None, 403),
    ("X-Real-IP 通用注入", "GET", "/", {"X-Real-IP": "1 union select 1,2"}, None, 403),
    ("Cookie 注入", "GET", "/", {"Cookie": "x=1 union select 1,2"}, None, 403),
    ("Cookie 百分号编码注入", "GET", "/", {"Cookie": "x=sleep%285%29"}, None, 403),
    ("POST 表单注入", "POST", "/echo",
     {"Content-Type": "application/x-www-form-urlencoded"}, "q=1 union select 1,2", 403),
    ("POST 表单布尔盲注使用 + 空格", "POST", "/echo",
     {"Content-Type": "application/x-www-form-urlencoded"}, "id=1+or+1=1", 403),
    ("POST JSON 后缀类型注入", "POST", "/echo",
     {"Content-Type": "application/problem+json"}, '{"q":"1 union select 1,2"}', 403),
    ("POST 普通文本类型注入", "POST", "/echo",
     {"Content-Type": "text/plain"}, "1 union select 1,2", 403),
    ("octet-stream 伪装文本注入", "POST", "/echo",
     {"Content-Type": "application/octet-stream"}, "1 union select 1,2", 403),
    ("multipart LF-only 注入", "POST", "/echo", MP_LF_HEADERS, MP_LF_ATTACK, 403),
    ("multipart 缺失 boundary", "POST", "/echo",
     {"Content-Type": "multipart/form-data"}, "1 union select 1,2", 403),
    ("multipart 正文无法解析", "POST", "/echo", MP_MAX_HEADERS,
     "--waf-integration-boundary\r\nbroken", 403),
    ("POST 正文 SSTI", "POST", "/echo",
     {"Content-Type": "application/x-www-form-urlencoded"}, "q=%7B%7B7*7%7D%7D", 403),
    ("multipart 长文本注入", "POST", "/echo", MP_MAX_HEADERS, MP_LONG, 403),
    ("multipart 多重编码注入", "POST", "/echo", MP_MAX_HEADERS, MP_ENCODED, 403),
    ("multipart 超过 64 个 part", "POST", "/echo", MP_MAX_HEADERS, MP_TOO_MANY, 403),
    # 回归：后端普遍大小写不敏感地解析媒体类型，"Application/Json" 不能被 WAF 漏检
    ("Content-Type 大小写绕过", "POST", "/echo",
     {"Content-Type": "Application/Json"}, '{"q":"1 union select 1,2"}', 403),
    # 回归：IIS 风格 %uXXXX 编码不能绕过（decode_chain 只解 %XX 时的漏网路径）
    ("IIS %u 编码注入", "GET",
     "/?id=%u0075%u006e%u0069%u006f%u006e%20select%201", {}, None, 403),
]


# 合成正常业务样本单列，保持既有基础矩阵和计数可比。
BUSINESS_CASES = {
    "商品检索": [
        ("多条件筛选", "GET", "/?category=books&page=2&sort=price", {}, None, 200),
        ("长查询字段", "GET", "/?notes=" + "blue-sky" * 512, {}, None, 200),
    ],
    "账户偏好": [
        ("长 Cookie", "GET", "/", {"Cookie": "prefs=" + "abcdef01" * 512}, None, 200),
        ("客户端版本", "GET", "/", {"User-Agent": "DemoMobile/2.1"}, None, 200),
    ],
    "内容编辑": [
        ("长文本草稿", "POST", "/echo", {"Content-Type": "text/plain"}, "blue sky " * 512, 200),
        ("中文订单备注", "POST", "/echo", {"Content-Type": "application/json"},
         '{"delivery":{"note":"请放前台，谢谢","count":2}}', 200),
    ],
    "页面导航": [
        ("来源与查询脱敏", "GET", "/echo?code=WF_QUERY_MARKER",
         {"Referer": "https://example.test/cart?ref=WF_REFERER_MARKER"}, None, 200),
    ],
}


def sample_field(path, headers, body):
    """标记用例的输入字段，不推断实际命中的规则。"""
    if body is not None:
        return "post-body"
    if "Cookie" in headers:
        return "cookie"
    if "User-Agent" in headers:
        return "user-agent"
    if headers:
        return "header"
    return "args" if "?" in path else "url"


class Results:
    def __init__(self):
        self.passed = self.failed = self.skipped = 0
        self.fields = collections.defaultdict(collections.Counter)

    def check(self, name, passed, detail="", field=None, outcome=None):
        if passed:
            self.passed += 1
        else:
            self.failed += 1
        if field:
            self.fields[(field, outcome)]["passed" if passed else "failed"] += 1
        print("[ OK ]" if passed else "[FAIL]", name, detail)

    def skip(self, name, reason):
        self.skipped += 1
        print("[SKIP]", name, reason)

    def sample(self, case, outcome, group="基础"):
        name, method, path, headers, body, want = case
        got, _ = request(method, path, headers, body)
        self.check(f"{group} / {name}", got == want, f"HTTP {got} (want {want})",
                   sample_field(path, headers, body), outcome)

    def summary(self):
        print("\n按样本输入字段统计，分母为已执行样本数")
        for (field, outcome), counts in sorted(self.fields.items()):
            passed, failed = counts["passed"], counts["failed"]
            print(f"{field:12s} 预期{outcome}  通过 {passed}/{passed + failed}  失败 {failed}")
        print(f"\n{self.passed} passed, {self.failed} failed, {self.skipped} skipped")
        if CI_DIR and self.skipped:
            print("[FAIL] CI 必须完成全部检查，不接受跳过项")
            return 1
        return 1 if self.failed else 0


def decode(payload):
    try:
        value = json.loads(payload)
        return value if isinstance(value, dict) else {}
    except (ValueError, UnicodeError):
        return {}


def check_status(results, label):
    status, payload = request("GET", "/waf-status")
    stats = decode(payload)
    results.check(f"{label} WAF 拦截模式、日志与就绪状态",
                  status == 200 and all(stats.get(key) == value for key, value in {
                      "ready": 1, "enabled": 1, "degraded": 0, "redirect": 1,
                      "attacklog": 1, "log_disabled": 0,
                  }.items()), f"HTTP {status}")
    for field, filename in RULE_FIELDS.items():
        lines = (RULE_DIR / filename).read_text(encoding="utf-8").splitlines()
        expected = sum(bool(s.strip()) and not s.lstrip().startswith("#") for s in lines)
        actual = stats.get("rules_" + field)
        results.check(f"{label} {filename} 加载数", actual == expected and expected > 0,
                      f"{actual}/{expected}")
    return stats


def check_metrics(results, stats):
    status, payload = request("GET", "/waf-metrics")
    metrics = {line.split()[0]: line.split()[1] for line in payload.decode(errors="replace").splitlines()
               if not line.startswith("#") and len(line.split()) == 2}
    pairs = {
        "waf_enabled": "enabled", "waf_redirect": "redirect", "waf_attacklog": "attacklog",
        "waf_log_disabled": "log_disabled", "waf_log_dropped": "log_dropped",
        "waf_stats_available": "stats_available",
        "waf_redis_enabled": "redis_enabled", "waf_redis_sync_errors_total": "redis_sync_errors",
        "waf_regex_errors_total": "regex_errors", "waf_failures_total": "waf_failures",
        "waf_failopen_total": "fail_open", "waf_failclosed_total": "fail_closed",
    }
    mismatches = [key for key, field in pairs.items()
                  if field not in stats or metrics.get(key) != str(stats[field])]
    # Redis 可能在两次状态读取之间完成同步，成功时间不要求完全相等。
    if "redis_last_success" not in stats or not metrics.get("waf_redis_last_success_seconds", "").isdigit():
        mismatches.append("waf_redis_last_success_seconds")
    results.check("状态与指标字段", status == 200 and metrics.get("waf_up") == "1" and not mismatches,
                  ", ".join(mismatches))

    for name, path, want, metric, field in [
        ("故障放行", "/test-fail-open", 200, "waf_failopen_total", "fail_open"),
        ("故障拒绝", "/test-fail-closed", 500, "waf_failclosed_total", "fail_closed"),
    ]:
        status, _ = request("GET", path)
        code, updated = request("GET", "/waf-metrics")
        expected = f"{metric} {stats.get(field, 0) + 1}".encode()
        results.check(name, status == want and code == 200 and expected in updated.splitlines(),
                      f"HTTP {status} (want {want})")


def config_snapshot():
    if not CI_DIR:
        return None
    root = CI_DIR / "waf" / "wafconf"
    names = [*RULE_FIELDS.values(), "ipwhitelist", "hostwhitelist", "ruleallowlist", "settings.conf"]
    return {name: (root / name).read_bytes() if (root / name).exists() else None for name in names}


def admin_get(action):
    status, payload = request("GET", "/waf-admin/api?action=" + action, auth=True)
    return decode(payload) if status == 200 else {}


def check_admin(results):
    if not ADMIN_PASS:
        results.skip("管理端认证、配置与上传回归", "未配置 WAF_ADMIN_PASS")
        return

    for path in ["/waf-admin/", "/waf-admin/inrowaf.svg", "/waf-admin/api?action=rules"]:
        code, _ = request("GET", path)
        results.check(f"{path} 未认证", code == 401, f"HTTP {code} (want 401)")

    headers = {}
    status, page = request("GET", "/waf-admin/", auth=True, response_headers=headers)
    csp = headers.get("content-security-policy", "")
    directives = {s.strip() for s in csp.split(";")}
    results.check("管理页认证与同源 CSP",
                  status == 200 and bool(page) and
                  {"default-src 'self'", "script-src 'self'", "style-src 'self'",
                   "connect-src 'self'", "frame-ancestors 'none'"} <= directives, f"HTTP {status}")

    results.check("控制台展示 InroWAF 品牌", b"InroWAF" in page and b"inrowaf.svg" in page)
    icon_headers = {}
    icon_status, icon = request("GET", "/waf-admin/inrowaf.svg", auth=True, response_headers=icon_headers)
    results.check("控制台图标类型与内容", icon_status == 200 and
                  icon_headers.get("content-type", "").split(";")[0] == "image/svg+xml" and
                  b"<svg" in icon and b"InroWAF" in icon, f"HTTP {icon_status}")

    dash = admin_get("dashboard&window=1h")
    buckets, traffic = dash.get("buckets", []), dash.get("traffic", {})
    waf = dash.get("waf", {})
    results.check("看板生效模式与统计可用性",
                  dash.get("ok") and waf.get("enabled") is True and waf.get("redirect") is True
                  and waf.get("attacklog") is True and traffic.get("available") is True)
    trend_ok = bool(buckets) and all(b.get("n") == b.get("blocked") for b in buckets)
    trend_ok = trend_ok and sum(b.get("blocked", 0) for b in buckets) == traffic.get("blocked")
    trend_ok = trend_ok and sum(b.get("total", 0) for b in buckets) == traffic.get("requests")
    results.check("看板趋势与卡片使用同一计数口径", trend_ok)

    token = admin_get("token").get("token")
    results.check("管理端获取 CSRF 令牌", isinstance(token, str) and bool(token))
    rule_response = admin_get("rules")
    original_rules = rule_response.get("files", {})
    rule_id_map = rule_response.get("ids", {})
    results.check("规则接口返回 ID 与行号映射",
                  all(original_rules.get(name) and any(len(e.get("id", "")) == 16 and e.get("line", 0) > 0
                      for e in rule_id_map.get(name, [])) for name in RULE_FIELDS.values()))

    def admin_post(obj, extra=None, csrf=token):
        headers = {"Content-Type": "application/json"}
        headers.update(extra or {})
        body = dict(obj)
        if csrf is not None:
            body["token"] = csrf
        status, raw = request("POST", "/waf-admin/api", headers, json.dumps(body), auth=True)
        return status, decode(raw)

    before = config_snapshot()
    # 使用合法但可识别的注释改动，将写入权限校验与正则编译校验分开。
    if original_rules.get("args") and token:
        trial = {"action": "rules_batch", "files": {"args": original_rules["args"] + "\n# WF_REJECT_MARKER\n"}}
        for name, field, csrf, extra, want in [
            ("跨站来源", "Origin", token, {"Origin": "https://other.invalid"}, 403),
            ("无效令牌", "CSRF", "invalid-ci-token", {}, 403),
            ("缺失令牌", "CSRF", None, {}, 403),
            ("错误内容类型", "Content-Type", token, {"Content-Type": "text/plain"}, 415),
        ]:
            status, error = admin_post(trial, extra, csrf)
            unchanged = before == config_snapshot() if CI_DIR else admin_get("rules").get("files") == original_rules
            results.check(f"管理写入拒绝{name}且规则未改动",
                          status == want and error.get("ok") is False and field in error.get("error", "")
                          and unchanged, f"HTTP {status} (want {want})")
    else:
        results.skip("写入前置校验", "原文件或令牌未取得")

    invalid_batch = {"action": "rules_batch", "files": dict(original_rules, args="(")}
    status, _ = admin_post(invalid_batch)
    results.check("规则整批校验失败不产生部分写入",
                  status == 400 and original_rules and admin_get("rules").get("files") == original_rules)
    status, _ = admin_post({"action": "lists_batch", "files": {"ruleallowlist": "bad|args|/x\n"}})
    results.check("非法规则例外整批拒绝", status == 400)
    if before is not None:
        results.check("拒绝后配置、规则、名单文件逐字节不变",
                      all(before.get(key) for key in RULE_FIELDS.values()) and before == config_snapshot())
    else:
        results.skip("拒绝后文件快照", "未配置 WAF_CI_DIR")

    status, sim = admin_post({"action": "simulate", "field": "args", "subject": "select 1 from users"})
    hits = sim.get("hits", [])
    results.check("规则模拟器返回稳定规则 ID", status == 200 and hits and len(hits[0].get("id", "")) == 16)
    results.check("攻击日志接口 lines 为数组", isinstance(admin_get("logs&limit=5").get("lines"), list))

    upload_body, upload_headers = upload_file("normal.txt")
    status, _ = request("POST", "/uploadFile", upload_headers, upload_body)
    results.check("上传接口未认证", status == 401, f"HTTP {status} (want 401)")

    if READONLY:
        for name in ("规则整批保存", "封禁原因", "重复封禁延期", "解封", "上传危险后缀",
                     "认证上传正常文件", "上传成功响应路径", "多文件上传回滚"):
            results.skip(name, "WAF_CI_READONLY=1")
        return

    if original_rules and token:
        status, response = admin_post({"action": "rules_batch", "files": original_rules})
        results.check("规则整批保存", status == 200 and response.get("ok"))
    else:
        results.skip("规则整批保存", "原文件或令牌未取得")

    def ban(ttl):
        code, _ = admin_post({"action": "ban", "ip": "203.0.113.10", "ttl": ttl})
        items = admin_get("banned").get("items", [])
        return code, next((item for item in items if item.get("ip") == "203.0.113.10"), {})

    first_code, first = ban(60)
    results.check("封禁列表返回封禁原因", first_code == 200 and first.get("reason") == "管理台手动封禁")
    second_code, second = ban(600)
    results.check("重复封禁更新持久化 TTL",
                  first_code == 200 and second_code == 200 and first.get("expire") and second.get("expire")
                  and second["expire"] > first["expire"] + 300)
    status, _ = admin_post({"action": "unban", "ip": "203.0.113.10"})
    banned = admin_get("banned")
    results.check("解封清理文件与内存", status == 200 and banned.get("ok") and
                  all(x.get("ip") != "203.0.113.10" for x in banned.get("items", [])))

    for name, filename, want in [("上传危险后缀", "shell.php", 403), ("认证上传正常文件", "normal.txt", 200)]:
        upload_body, upload_headers = upload_file(filename)
        got, payload = request("POST", "/uploadFile", upload_headers, upload_body, auth=True)
        results.check(name, got == want, f"HTTP {got} (want {want})")
        if want == 200:
            urls = decode(payload).get("data", [])
            results.check("上传成功响应只包含下载路径",
                          urls and all(x.startswith("/myfiles/") and not x.startswith(("/myfiles//", "/myfiles/../"))
                                       for x in urls))

    if CI_DIR:
        upload_dir = CI_DIR / "upload"
        before_upload = set(upload_dir.iterdir())
        upload_body, upload_headers = upload_files([("first-normal.txt", "first"), ("second-shell.php", "bad")])
        got, _ = request("POST", "/uploadFile", upload_headers, upload_body, auth=True)
        results.check("多文件上传中途失败会回滚已保存文件",
                      got == 403 and set(upload_dir.iterdir()) == before_upload, f"HTTP {got}")
    else:
        results.skip("多文件上传回滚", "未配置 WAF_CI_DIR")


def check_logs(results, started):
    if not CI_DIR:
        results.skip("访问日志标记与日志脱敏核对", "未配置 WAF_CI_DIR")
        return
    spec = importlib.util.spec_from_file_location(
        "redteam_monitor", Path(__file__).resolve().parents[1] / "deploy" / "redteam-monitor.py")
    monitor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(monitor)
    access = CI_DIR / "logs" / "access.log"
    attack = CI_DIR / "logs" / "waf" / "attack.log"
    args = types.SimpleNamespace(access=str(access), logdir=str(attack.parent))
    # 三项正文专项检查。认证上传的两次后缀拒绝仅在完整 CI 中执行。
    expected = len(DENY_CASES) + 3 + (2 if ADMIN_PASS and not READONLY else 0)
    deadline = time.monotonic() + 6
    while True:
        lines = monitor.tail_lines(access)
        attacks = monitor.tail_lines(attack)
        totals = monitor.analyze(args, started, set())
        # 复用原有例外路径外拦截用例。等待异步批量写盘，避免空文件也算通过。
        if (any("/exception/other" in row for row in attacks) and totals["blocked"] >= expected
                or time.monotonic() >= deadline):
            break
        time.sleep(0.1)
    results.check("access.log 精确记录 WAF 拦截", totals["blocked"] == expected,
                  f'{totals["blocked"]}/{expected}')
    results.check("访问日志保留路径并移除请求与来源查询串",
                  any('"GET /echo HTTP/' in line and '"https://example.test/cart"' in line for line in lines)
                  and not any("WF_QUERY_MARKER" in line or "WF_REFERER_MARKER" in line for line in lines))
    fields = [line.split("\t") for line in attacks]
    results.check("攻击日志保留五列、路径和规则且不含查询串",
                  any(len(row) == 5 and row[2].endswith(" /exception/other") and row[4] for row in fields)
                  and all(len(row) == 5 and "?" not in row[2] for row in fields))


def main():
    started = time.time() - 2
    print("target:", BASE)
    results = Results()
    before = check_status(results, "执行前")
    results.check("初始正则运行错误为零", before.get("regex_errors") == 0)
    check_metrics(results, before)
    check_admin(results)

    for case in ALLOW_CASES:
        results.sample(case, "放行")
    for group, cases in BUSINESS_CASES.items():
        for case in cases:
            results.sample(case, "放行", group)
    for case in DENY_CASES:
        results.sample(case, "拦截")

    # 正文专项用例与原有矩阵分开统计。
    for label, (got, _) in [
        ("chunked 大正文落盘", chunked_post("/echo", "application/json", b"x" * 300000)),
        ("GET chunked 正文检测", chunked_post("/", "text/plain", b"1 union select 1,2", method="GET")),
        ("缺失 Content-Type 仍检测正文", post_no_content_type("/echo", b'{"q":"1 union select 1,2"}')),
    ]:
        results.check(label, got == 403, f"HTTP {got} (want 403)", "post-body", "拦截")

    after = check_status(results, "执行后")
    results.check("正则运行错误无新增", before.get("regex_errors") == after.get("regex_errors") == 0,
                  f'{before.get("regex_errors")} -> {after.get("regex_errors")}')
    check_logs(results, started)
    return results.summary()


if __name__ == "__main__":
    sys.exit(main())
