#!/usr/bin/env python3
"""Synthetic regressions for bounded ARTEX HTTP response handling."""

import importlib.util
import http.client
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
    def serve(self, body, declared=None, status=200, headers=None, hits=None):
        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def do_GET(self):
                if hits is not None:
                    hits.append(self.headers.get("Authorization"))
                self.send_response(status)
                if declared is not None:
                    self.send_header("Content-Length", str(declared))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.timeout = 0.2
        thread = threading.Thread(target=server.handle_request, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        return server, thread

    def api_path(self, server, path, token=None):
        origin = f"http://127.0.0.1:{server.server_port}"
        with mock.patch.object(artex_seed, "ARTEX_URL", origin):
            return artex_seed.api("GET", path, token=token, timeout=2)

    def api_health(self, server):
        return self.api_path(server, "/api/health")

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

    def test_early_declared_size_rejection_uses_real_health_limit(self):
        server, thread = self.serve(b"{}", declared=64 * 1024 + 1)
        with self.assertRaisesRegex(
            artex_seed.ResponseLimitError, "declared body exceeds"
        ):
            self.api_health(server)
        thread.join(2)

    def test_malformed_and_negative_lengths_fail(self):
        for declared in ("-1", "+2", "not-a-number"):
            with self.subTest(declared=declared):
                server, thread = self.serve(b"{}", declared=declared)
                with self.assertRaises(artex_seed.ResponseLimitError):
                    self.api_health(server)
                thread.join(2)

    def test_overlong_numeric_length_is_a_limit_error(self):
        server, thread = self.serve(b"{}", declared="9" * 5000)
        with self.assertRaises(artex_seed.ResponseLimitError):
            self.api_health(server)
        thread.join(2)

    def test_transport_length_parse_error_is_a_limit_error(self):
        with mock.patch.object(
            artex_seed._OPENER,
            "open",
            side_effect=ValueError("invalid literal for int()"),
        ):
            with self.assertRaisesRegex(
                artex_seed.ResponseLimitError, "invalid response length"
            ):
                artex_seed.api("GET", "/api/health")

    def test_transport_conflicting_length_exception_is_a_limit_error(self):
        with mock.patch.object(
            artex_seed._OPENER,
            "open",
            side_effect=http.client.HTTPException("conflicting Content-Length"),
        ):
            with self.assertRaisesRegex(
                artex_seed.ResponseLimitError, "invalid response length"
            ):
                artex_seed.api("GET", "/api/health")

    def test_unrelated_transport_exception_remains_retryable(self):
        failure = http.client.HTTPException("remote disconnected")
        with mock.patch.object(artex_seed._OPENER, "open", side_effect=failure):
            with self.assertRaises(http.client.HTTPException) as caught:
                artex_seed.api("GET", "/api/health")
        self.assertIs(caught.exception, failure)

    def test_conflicting_declared_lengths_fail_before_reading(self):
        response = mock.Mock()
        response.headers.get_all.return_value = ["2", "100"]
        response.headers.get.return_value = "2"
        with self.assertRaisesRegex(
            artex_seed.ResponseLimitError, "conflicting Content-Length"
        ):
            artex_seed.read_bounded_response(response, 64)
        response.read.assert_not_called()

    def test_general_json_exact_limit_and_overflow(self):
        limit = artex_seed.JSON_BODY_LIMIT
        exact = b"{}" + b" " * (limit - 2)
        server, thread = self.serve(exact, declared=len(exact))
        status, body = self.api_path(server, "/api/tasks")
        self.assertEqual((status, body), (200, {}))
        thread.join(2)

        overflow = b"{}" + b" " * (limit - 1)
        for declared in (len(overflow), None):
            with self.subTest(declared=declared):
                server, thread = self.serve(overflow, declared=declared)
                with self.assertRaises(artex_seed.ResponseLimitError):
                    self.api_path(server, "/api/tasks")
                thread.join(2)

    def test_http_error_body_is_bounded(self):
        server, thread = self.serve(b"x" * (64 * 1024 + 1), status=500)
        with self.assertRaises(artex_seed.ResponseLimitError):
            self.api_health(server)
        thread.join(2)

    def test_redirect_is_refused_without_contacting_or_leaking_to_target(self):
        target_hits = []
        target, target_thread = self.serve(b"{}", declared=2, hits=target_hits)
        target_url = f"http://127.0.0.1:{target.server_port}/api/health"
        source, source_thread = self.serve(
            b"{}", declared=2, status=302, headers={"Location": target_url}
        )
        status, _ = self.api_path(source, "/api/health", token="secret")
        self.assertEqual(status, 302)
        source_thread.join(2)
        target_thread.join(2)
        self.assertEqual(target_hits, [])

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
