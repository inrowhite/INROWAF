"""Keep the supplemental fixtures, framing and historical workloads separate."""
import json
from pathlib import Path
import unittest

import bench_compare as original
import bench_extra as extra


class SupplementalBenchTests(unittest.TestCase):
    def test_post_payloads(self):
        for case, media, size in (("multilingual_json", b"application/json", 2303),
                                  ("candidate_text", b"text/plain", 4096)):
            head, body = extra.message(case).split(b"\r\n\r\n", 1)
            self.assertTrue(head.startswith(b"POST /echo HTTP/1.1\r\n"))
            self.assertIn(b"Content-Type: " + media, head.split(b"\r\n"))
            self.assertIn(f"Content-Length: {size}".encode(), head.split(b"\r\n"))
            self.assertEqual(len(body), size)
            if case == "multilingual_json":
                data = json.loads(body)
                self.assertEqual(len(data["items"]), 4)
                self.assertIn('\nLeave at "Reception" \\ 受付', data["备注"])
            else:
                for word in (b"select", b"group", b"and"):
                    self.assertIn(word, body.lower())

    def test_complex_cookie(self):
        value, end = extra.message("complex_cookie").split(b"Cookie: ")[1].split(b"\r\n", 1)
        self.assertEqual(end, b"\r\n")
        self.assertEqual(len(value), 1113)
        self.assertIn(b"%252F", value)
        self.assertEqual(len(value.split(b"; ")), 6)
        self.assertEqual(len(value.split(b"cart=")[1].split(b".")), 100)

    def test_mixed_cycle(self):
        self.assertEqual(original.CASES, ("get", "query", "json", "cookie"))
        frames = extra.message("mixed").split(b"\0")
        self.assertEqual(len(frames), 5)
        self.assertEqual(frames[0], original.message("get"))
        self.assertTrue(frames[1].startswith(original.message("query")[:-2]))
        for name in (b"Referer", b"Origin", b"X-Requested-With", b"X-Forwarded-For"):
            self.assertIn(b"\r\n" + name + b": ", frames[1])
        self.assertEqual(frames[2:], [extra.message(name) for name in extra.CASES[:-1]])
        self.assertEqual([n % len(frames) for n in (125, 2500)], [0, 0])
        with self.assertRaises(ValueError):
            extra.message("other")

    def test_client_generation(self):
        source = Path(__file__).with_name("bench_client.go").read_text("utf-8")
        generated = extra.client_source(source)
        self.assertIn("frames[(offset+warm+j)%len(frames)]", generated)
        start = "resp, err := http.ReadResponse"
        self.assertEqual(generated[generated.index(start):], source[source.index(start):])
        for changed in (source.replace("conn.Write(request)", "write(request)"), source + source):
            with self.assertRaises(RuntimeError):
                extra.client_source(changed)
