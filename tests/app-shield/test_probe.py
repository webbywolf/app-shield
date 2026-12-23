"""Tests for scripts/probe_open_routes.py against a local server on 127.0.0.1."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import common as c


class Handler(BaseHTTPRequestHandler):
    auth_broken = False
    seen = []

    def _answer(self):
        Handler.seen.append((self.command, self.path, dict(self.headers)))
        table = {
            "/open": (200, {}), "/health": (200, {}), "/private": (401, {}), "/forbidden": (403, {}),
            "/to-login": (302, {"Location": "/login?next=%2Fprivate"}), "/login": (200, {}),
            "/boom": (500, {}),
        }
        status, headers = table.get(self.path, (404, {}))
        if Handler.auth_broken and self.path == "/private":
            status = 200
        body = b'{"rows":["confidential-row"]}' if status == 200 else b"{}"
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_OPTIONS = do_POST = _answer

    def log_message(self, *args):
        pass


ROUTES = ["/open", "/private", "/forbidden", "/to-login", "/missing", "/boom", "public /health"]


class ProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        Handler.seen = []
        Handler.auth_broken = False

    def probe(self, routes, *extra, own=True):
        args = ["--base-url", self.base, "--delay", "0", "--json"]
        for r in routes:
            args += ["--route", r]
        if own:
            args.append("--i-own-this-system")
        rc, out, err = c.run_py(c.PROBE, args + list(extra))
        data = json.loads(out) if out.strip().startswith("{") else None
        return rc, data, out, err

    def test_refuses_without_the_ownership_flag(self):
        rc, data, _, err = self.probe(ROUTES, own=False)
        self.assertEqual(rc, 2)
        self.assertIn("WARNING", err)
        self.assertIn("refused", err)
        self.assertEqual(Handler.seen, [], "no request may be sent before confirmation")

    def test_classifies_each_route(self):
        rc, data, out, err = self.probe(ROUTES)
        self.assertEqual(rc, 1)
        self.assertIn("WARNING", err)
        got = {r["route"]: (r["status"], r["result"]) for r in data["results"]}
        self.assertEqual(got, {
            "/open": (200, "OPEN"), "/private": (401, "protected"), "/forbidden": (403, "protected"),
            "/to-login": (302, "redirect"), "/missing": (404, "not-found"), "/boom": (500, "server-error"),
            "/health": (200, "public-ok"),
        })
        self.assertEqual(data["summary"], {"routes": 7, "open": 1, "reachable": 7})
        self.assertNotIn("confidential-row", out, "response bodies are never printed")

    def test_sends_no_credentials_reads_only_and_follows_no_redirect(self):
        self.probe(ROUTES)
        self.assertEqual({m for m, _, _ in Handler.seen}, {"GET"})
        self.assertEqual(len(Handler.seen), 7)
        self.assertNotIn("/login?next=%2Fprivate", [p for _, p, _ in Handler.seen])
        for _, _, headers in Handler.seen:
            lowered = {k.lower() for k in headers}
            self.assertFalse(lowered & {"authorization", "cookie", "x-api-key"})

    def test_exit_zero_when_only_expected_public_routes_answer(self):
        rc, data, _, _ = self.probe(["public /open", "/private", "public /health"])
        self.assertEqual(rc, 0)
        self.assertEqual(data["summary"]["open"], 0)

    def test_negative_control_broken_auth_is_reported(self):
        """Exit 0 above is real: when the server stops checking, the probe says OPEN."""
        self.assertEqual(self.probe(["/private"])[0], 0)
        Handler.auth_broken = True
        rc, data, _, _ = self.probe(["/private"])
        self.assertEqual(rc, 1)
        self.assertEqual(data["results"][0]["result"], "OPEN")

    def test_head_method(self):
        rc, data, _, _ = self.probe(["/open", "/private"], "--method", "HEAD")
        self.assertEqual(rc, 1)
        self.assertEqual({m for m, _, _ in Handler.seen}, {"HEAD"})

    def test_write_methods_are_not_available(self):
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            rc, _, _, err = self.probe(["/open"], "--method", method)
            self.assertEqual(rc, 2)
        self.assertEqual(Handler.seen, [])

    def test_routes_must_be_paths_on_the_base_host(self):
        for bad in ("http://other.shield-demo.invalid/x", "//other.shield-demo.invalid/x", "no-slash"):
            rc, _, _, err = self.probe([bad])
            self.assertEqual(rc, 2, bad)
        rc, _, _ = c.run_py(c.PROBE, ["--base-url", "ftp://127.0.0.1/", "--route", "/x", "--i-own-this-system"])
        self.assertEqual(rc, 2)
        rc, _, _ = c.run_py(c.PROBE, ["--base-url", "http://u:p@127.0.0.1:9/", "--route", "/x", "--i-own-this-system"])
        self.assertEqual(rc, 2)
        self.assertEqual(Handler.seen, [])

    def test_unreachable_target_is_not_reported_as_clean(self):
        closed = HTTPServer(("127.0.0.1", 0), Handler)
        port = closed.server_address[1]
        closed.server_close()
        rc, out, _ = c.run_py(c.PROBE, ["--base-url", "http://127.0.0.1:%d" % port, "--route", "/x",
                                        "--i-own-this-system", "--delay", "0", "--timeout", "2"])
        self.assertEqual(rc, 2)
        self.assertIn("proves nothing", out)

    def test_routes_file(self):
        import os, tempfile
        fd, path = tempfile.mkstemp(suffix=".txt")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write("# my routes\n/open\n\npublic /health  # liveness\n/private\n")
            rc, out, _ = c.run_py(c.PROBE, ["--base-url", self.base, "--routes-file", path,
                                            "--i-own-this-system", "--delay", "0"])
            self.assertEqual(rc, 1)
            self.assertIn("OPEN", out)
            self.assertIn("3 routes, 3 answered, 1 OPEN", out)
        finally:
            os.remove(path)


if __name__ == "__main__":
    unittest.main()
