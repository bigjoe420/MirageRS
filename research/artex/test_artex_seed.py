#!/usr/bin/env python3
"""Synthetic regressions for bounded ARTEX HTTP response handling."""

import importlib.util
from pathlib import Path
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

MODULE_PATH = Path(__file__).with_name("artex_seed.py")
SPEC = importlib.util.spec_from_file_location("artex_seed", MODULE_PATH)
artex_seed = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(artex_seed)


class BoundedResponseTests(unittest.TestCase):
    def serve(self, body, declared=None, status=200):
        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def do_GET(self):
                self.send_response(status)
                if declared is not None:
                    self.send_header("Content-Length", str(declared))
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.handle_request, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        return server, thread

    def api_health(self, server):
        origin = f"http://127.0.0.1:{server.server_port}"
        with mock.patch.object(artex_seed, "ARTEX_URL", origin):
            return artex_seed.api("GET", "/api/health", timeout=2)

    def test_truncated_valid_json_prefix_fails(self):
        server, thread = self.serve(b"{}", declared=100)
        with self.assertRaisesRegex(artex_seed.ResponseLimitError, "truncated"):
            self.api_health(server)
        thread.join(2)

    def test_boundary_exact_body_succeeds(self):
        body = b"x" * 64
        server, thread = self.serve(body, declared=64)
        with artex_seed.urllib.request.urlopen(
            f"http://127.0.0.1:{server.server_port}/", timeout=2
        ) as response:
            raw = artex_seed.read_bounded_response(response, 64)
        self.assertEqual(raw, body)
        thread.join(2)

    def test_declared_and_undeclared_one_byte_overflow_fail(self):
        body = b"x" * (64 * 1024 + 1)
        for declared in (len(body), None):
            with self.subTest(declared=declared):
                server, thread = self.serve(body, declared=declared)
                with self.assertRaises(artex_seed.ResponseLimitError):
                    self.api_health(server)
                thread.join(2)

    def test_malformed_negative_and_oversize_lengths_fail(self):
        for declared in ("-1", "not-a-number", 65):
            with self.subTest(declared=declared):
                server, thread = self.serve(b"{}", declared=declared)
                with self.assertRaises(artex_seed.ResponseLimitError):
                    self.api_health(server)
                thread.join(2)

    def test_http_error_body_is_bounded(self):
        server, thread = self.serve(b"x" * (64 * 1024 + 1), status=500)
        with self.assertRaises(artex_seed.ResponseLimitError):
            self.api_health(server)
        thread.join(2)

    def test_health_limit_error_is_not_retried(self):
        with mock.patch.object(
            artex_seed,
            "api",
            side_effect=artex_seed.ResponseLimitError("too large"),
        ), mock.patch.object(artex_seed.time, "sleep") as sleep:
            with self.assertRaises(artex_seed.ResponseLimitError):
                artex_seed.wait_for_artex()
        sleep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
