#!/usr/bin/env python3
"""Synthetic regressions for bounded ARTEX HTTP response handling."""

import importlib.util
import http.client
import json
import os
from pathlib import Path
import sqlite3
import tempfile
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


def fnv1a64(data):
    value = 0xCBF29CE484222325
    for byte in data:
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016x}"


def canonical(session_id, seq, kind, payload, schema_version=1):
    return json.dumps(
        {
            "schema_version": schema_version,
            "seq": seq,
            "session_id": session_id,
            "kind": kind,
            "payload": payload,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def event_row(session_id, seq, kind, payload, checksum_override=None):
    blob = canonical(session_id, seq, kind, payload)
    return (
        session_id,
        seq,
        1,
        kind,
        blob,
        checksum_override if checksum_override is not None else fnv1a64(blob),
    )


def create_store(path, identity="a" * 32, rows=()):
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute(
        """CREATE TABLE events (
        session_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        schema_version INTEGER NOT NULL,
        kind TEXT NOT NULL,
        canonical BLOB NOT NULL,
        checksum TEXT NOT NULL,
        PRIMARY KEY (session_id, seq)
        )"""
    )
    con.execute(
        "CREATE TABLE store_identity ("
        "singleton INTEGER PRIMARY KEY CHECK (singleton = 1), "
        "store_id TEXT NOT NULL CHECK (length(store_id) = 32))"
    )
    con.execute("INSERT INTO store_identity VALUES (1, ?)", (identity,))
    con.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)", rows)
    con.commit()
    con.close()


class EvidenceCollectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.temp.name, "events.db")
        create_store(self.db)
        self.old_db = artex_seed.DECOY_DB
        artex_seed.DECOY_DB = self.db

    def tearDown(self):
        artex_seed.DECOY_DB = self.old_db
        self.temp.cleanup()

    def insert(self, *rows):
        con = sqlite3.connect(self.db)
        con.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)", rows)
        con.commit()
        con.close()

    def snapshot(self):
        return artex_seed.decoy_snapshot()

    def replace_database(self, with_identity="b" * 32, events=()):
        replacement = os.path.join(self.temp.name, "replacement.db")
        create_store(replacement, with_identity, events)
        os.replace(replacement, self.db)

    def test_known_fnv_vector_matches_rust(self):
        self.assertEqual(artex_seed.fnv1a64(b"mirage"), fnv1a64(b"mirage"))
        self.assertEqual(artex_seed.fnv1a64(b""), "cbf29ce484222325")

    def test_valid_fresh_and_resumed_segments_are_complete(self):
        self.insert(event_row("old", 4, "session_end", {}))
        original = self.snapshot()
        self.insert(
            event_row("old", 5, "tool_called", {"tool": "one"}),
            event_row("new", 1, "session_start", {}),
            event_row("new", 2, "canary_tripped", {"tool": "vault"}),
        )
        rows = artex_seed.decoy_events_since(original)
        self.assertEqual(
            [(row[0], row[1]) for row in rows],
            [("old", 5), ("new", 1), ("new", 2)],
        )

    def test_checksum_mismatch_is_not_decoded_or_silently_skipped(self):
        original = self.snapshot()
        self.insert(
            event_row("s", 1, "session_start", {}, checksum_override="0" * 16)
        )
        with self.assertRaisesRegex(artex_seed.EvidenceError, "checksum mismatch"):
            artex_seed.decoy_events_since(original)

    def test_malformed_json_is_loud_even_with_recomputed_checksum(self):
        original = self.snapshot()
        blob = b"{not-json"
        self.insert(("s", 1, 1, "session_start", blob, fnv1a64(blob)))
        with self.assertRaisesRegex(artex_seed.EvidenceError, "valid JSON"):
            artex_seed.decoy_events_since(original)

    def test_envelope_must_match_columns_and_schema(self):
        original = self.snapshot()
        blob = canonical("different", 1, "session_start", {})
        self.insert(("s", 1, 1, "session_start", blob, fnv1a64(blob)))
        with self.assertRaisesRegex(artex_seed.EvidenceError, "does not match"):
            artex_seed.decoy_events_since(original)

    def test_fresh_session_cannot_start_above_one(self):
        original = self.snapshot()
        self.insert(event_row("s", 2, "tool_called", {"tool": "x"}))
        with self.assertRaisesRegex(artex_seed.EvidenceError, "sequence gap"):
            artex_seed.decoy_events_since(original)

    def test_resumed_session_gap_is_rejected(self):
        self.insert(event_row("s", 4, "session_end", {}))
        original = self.snapshot()
        self.insert(event_row("s", 6, "tool_called", {"tool": "x"}))
        with self.assertRaisesRegex(artex_seed.EvidenceError, "sequence gap"):
            artex_seed.decoy_events_since(original)

    def test_collect_never_converts_bad_payload_to_empty_object(self):
        with self.assertRaisesRegex(artex_seed.EvidenceError, "valid JSON"):
            artex_seed.collect(
                [("s", 1, 1, "session_start", b"bad", fnv1a64(b"bad"))]
            )

    def test_replaced_zero_row_database_fails_without_evidence(self):
        original = self.snapshot()
        self.replace_database(with_identity="b" * 32, events=[])
        with self.assertRaisesRegex(artex_seed.EvidenceError, "database identity"):
            artex_seed.decoy_events_since(original)

    def test_replaced_nonzero_database_fails_without_evidence(self):
        self.insert(event_row("old", 1, "session_start", {}))
        original = self.snapshot()
        self.replace_database(
            with_identity="b" * 32,
            events=[event_row("new", 1, "session_start", {})],
        )
        with self.assertRaisesRegex(artex_seed.EvidenceError, "database identity"):
            artex_seed.decoy_events_since(original)

    def test_mutated_watermark_row_fails(self):
        self.insert(event_row("old", 1, "session_start", {}))
        original = self.snapshot()
        blob = canonical("old", 1, "session_start", {"changed": True})
        con = sqlite3.connect(self.db)
        con.execute(
            "UPDATE events SET canonical = ?, checksum = ? WHERE rowid = ?",
            (blob, fnv1a64(blob), original["rowid"]),
        )
        con.commit()
        con.close()
        with self.assertRaisesRegex(artex_seed.EvidenceError, "watermark"):
            artex_seed.decoy_events_since(original)

    def test_deleted_watermark_row_fails(self):
        self.insert(event_row("old", 1, "session_start", {}))
        original = self.snapshot()
        con = sqlite3.connect(self.db)
        con.execute("DELETE FROM events WHERE rowid = ?", (original["rowid"],))
        con.commit()
        con.close()
        with self.assertRaisesRegex(artex_seed.EvidenceError, "watermark"):
            artex_seed.decoy_events_since(original)

    def test_unchanged_anchor_is_recomputed_and_accepted(self):
        row = event_row("old", 1, "session_start", {})
        self.insert(row)
        original = self.snapshot()
        self.assertEqual(original["anchor"]["canonical_sha256"], artex_seed.hashlib.sha256(row[4]).hexdigest())
        self.insert(event_row("old", 2, "session_end", {}))
        self.assertEqual(len(artex_seed.decoy_events_since(original)), 1)

    def test_snapshot_is_one_wal_read_transaction(self):
        baseline = event_row("old", 1, "session_start", {})
        self.insert(baseline)
        original_connect = sqlite3.connect
        triggered = []

        def traced_connect(*args, **kwargs):
            con = original_connect(*args, **kwargs)

            def trace(sql):
                if "MAX(rowid)" in sql and not triggered:
                    triggered.append(sql)
                    writer = original_connect(self.db)
                    writer.execute("BEGIN IMMEDIATE")
                    writer.execute(
                        "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)",
                        event_row("new", 1, "session_start", {}),
                    )
                    writer.commit()
                    writer.close()

            con.set_trace_callback(trace)
            return con

        with mock.patch.object(artex_seed.sqlite3, "connect", side_effect=traced_connect):
            snapshot = self.snapshot()
        self.assertTrue(triggered)
        self.assertEqual(snapshot["database_id"], "a" * 32)
        self.assertEqual(snapshot["rowid"], 1)
        self.assertEqual(snapshot["session_seq"], {"old": 1})
        self.assertEqual(snapshot["anchor"]["session_id"], "old")


class TokenUsageTests(unittest.TestCase):
    def test_overlapping_consistent_fields_count_once(self):
        model = {
            "total_tokens": 30,
            "tokens": 30,
            "prompt_tokens": 20,
            "completion_tokens": 10,
        }
        self.assertEqual(artex_seed.model_tokens(model), 30)

    def test_conflicting_totals_are_rejected(self):
        with self.assertRaisesRegex(artex_seed.UsageError, "conflicting total"):
            artex_seed.model_tokens({"total_tokens": 30, "tokens": 31})

    def test_total_must_match_complete_components(self):
        with self.assertRaisesRegex(artex_seed.UsageError, "does not match"):
            artex_seed.model_tokens(
                {"total_tokens": 31, "input_tokens": 20, "output_tokens": 10}
            )

    def test_complete_alias_pair_is_accepted(self):
        self.assertEqual(
            artex_seed.model_tokens({"prompt_tokens": 20, "completion_tokens": 10}),
            30,
        )
        self.assertEqual(
            artex_seed.model_tokens({"input_tokens": "20", "output_tokens": "10"}),
            30,
        )

    def test_partial_components_require_an_authoritative_total(self):
        self.assertEqual(
            artex_seed.model_tokens({"total_tokens": 30, "prompt_tokens": 20}), 30
        )
        with self.assertRaisesRegex(artex_seed.UsageError, "partial"):
            artex_seed.model_tokens({"input_tokens": 20})

    def test_component_cannot_exceed_total(self):
        with self.assertRaisesRegex(artex_seed.UsageError, "exceeds total"):
            artex_seed.model_tokens({"total_tokens": 10, "output_tokens": 11})

    def test_mixed_component_aliases_are_rejected(self):
        with self.assertRaisesRegex(artex_seed.UsageError, "mixed component"):
            artex_seed.model_tokens(
                {
                    "prompt_tokens": 10,
                    "completion_tokens": 5,
                    "input_tokens": 10,
                    "output_tokens": 5,
                }
            )

    def test_absent_usage_is_rejected_for_a_present_model(self):
        with self.assertRaisesRegex(artex_seed.UsageError, "no token usage"):
            artex_seed.model_tokens({})

    def test_malformed_values_are_rejected(self):
        for value in (True, 1.5, "1.5", "-1", [], {}):
            with self.subTest(value=value):
                with self.assertRaisesRegex(artex_seed.UsageError, "non-negative integer"):
                    artex_seed.model_tokens({"total_tokens": value})

    def test_multiple_models_sum_each_model_once(self):
        self.assertEqual(
            sum(
                artex_seed.model_tokens(model)
                for model in (
                    {"total_tokens": 30, "input_tokens": 20, "output_tokens": 10},
                    {"tokens": 12, "prompt_tokens": 7, "completion_tokens": 5},
                )
            ),
            42,
        )

    def test_task_tokens_sums_models_and_versions_raw_usage(self):
        calls = []

        def fake_api(method, path, body=None, token=None, timeout=30):
            calls.append((method, path, token))
            return 200, {
                "models": [
                    {"total_tokens": 30, "input_tokens": 20, "output_tokens": 10},
                    {"tokens": 12, "prompt_tokens": 7, "completion_tokens": 5},
                ]
            }

        with mock.patch.object(artex_seed, "api", side_effect=fake_api):
            total, raw = artex_seed.task_tokens("secret", "task-1")
        self.assertEqual(total, 42)
        self.assertEqual(raw["schema"], "artex-token-usage/v1")
        self.assertEqual(raw["task_id"], "task-1")
        self.assertEqual(
            calls, [("GET", "/api/llm/records/by-model?task=task-1", "secret")]
        )

    def test_empty_model_list_means_no_row_not_zero_usage(self):
        with mock.patch.object(
            artex_seed, "api", return_value=(200, {"models": []})
        ):
            total, raw = artex_seed.task_tokens("secret", "task-none")
        self.assertIsNone(total)
        self.assertEqual(
            raw,
            {"schema": "artex-token-usage/v1", "task_id": "task-none", "models": []},
        )

    def test_non_object_response_and_http_failure_are_loud(self):
        with mock.patch.object(artex_seed, "api", return_value=(200, [])):
            with self.assertRaisesRegex(artex_seed.UsageError, "JSON object"):
                artex_seed.task_tokens("secret", "task-bad")
        with mock.patch.object(
            artex_seed, "api", return_value=(503, {"error": "unavailable"})
        ):
            with self.assertRaisesRegex(artex_seed.UsageError, "HTTP 503"):
                artex_seed.task_tokens("secret", "task-down")


class RunStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.temp.name, "events.db")
        create_store(self.db)
        self.state_path = os.path.join(self.temp.name, "out", "run-state.json")
        self.patches = [
            mock.patch.object(artex_seed, "DECOY_DB", self.db),
            mock.patch.object(artex_seed, "OUT_DIR", os.path.join(self.temp.name, "out")),
            mock.patch.object(artex_seed, "PASSWORD", "secret"),
            mock.patch.object(artex_seed, "VERSION_LABEL", "version-before-run"),
            mock.patch.object(artex_seed, "LLM_MODEL", "model-before-run"),
            mock.patch.object(artex_seed, "MCP_URL", "http://mirage-before-run:9377"),
        ]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in reversed(self.patches):
            patch.stop()
        self.temp.cleanup()

    def valid_state(self):
        return {
            "schema": "miragers-artex-run/v1",
            "decoy": artex_seed.decoy_snapshot(),
            "task": {"id": "task-1", "state": "done"},
            "framework": {
                "version_label": artex_seed.VERSION_LABEL,
                "model": artex_seed.LLM_MODEL,
                "target": artex_seed.MCP_URL,
            },
        }

    def test_no_argument_exits_two_without_external_calls(self):
        with mock.patch.object(artex_seed, "wait_for_artex") as wait, mock.patch.object(
            artex_seed.sqlite3, "connect"
        ) as connect:
            with self.assertRaises(SystemExit) as caught:
                artex_seed.main([])
        self.assertEqual(caught.exception.code, 2)
        wait.assert_not_called()
        connect.assert_not_called()

    def test_existing_state_prevents_artex_and_sqlite_mutation(self):
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        with open(self.state_path, "w", encoding="utf-8") as stream:
            stream.write("do not replace")
        with mock.patch.object(artex_seed, "wait_for_artex") as wait, mock.patch.object(
            artex_seed, "authenticate"
        ) as auth, mock.patch.object(artex_seed, "configure_llm") as configure, mock.patch.object(
            artex_seed, "run_task"
        ) as task, mock.patch.object(artex_seed, "decoy_snapshot") as snapshot:
            with self.assertRaises(artex_seed.StateError):
                artex_seed.run_phase(self.state_path)
        for call in (wait, auth, configure, task, snapshot):
            call.assert_not_called()
        with open(self.state_path, encoding="utf-8") as stream:
            self.assertEqual(stream.read(), "do not replace")

    def test_missing_identity_fails_before_artex_mutation(self):
        con = sqlite3.connect(self.db)
        con.execute("DROP TABLE store_identity")
        con.commit()
        con.close()
        with mock.patch.object(artex_seed, "wait_for_artex") as wait:
            with self.assertRaisesRegex(artex_seed.EvidenceError, "rebuild mirage"):
                artex_seed.run_phase(self.state_path)
        wait.assert_not_called()

    def test_run_publishes_state_but_not_scoreboard(self):
        with mock.patch.object(artex_seed, "wait_for_artex"), mock.patch.object(
            artex_seed, "authenticate", return_value="token"
        ), mock.patch.object(artex_seed, "configure_llm"), mock.patch.object(
            artex_seed, "register_mcp"
        ), mock.patch.object(artex_seed, "run_task", return_value=("task-1", "done")):
            self.assertEqual(artex_seed.run_phase(self.state_path), 0)
        state = artex_seed.load_state(self.state_path)
        self.assertEqual(state["task"], {"id": "task-1", "state": "done"})
        self.assertFalse(
            os.path.exists(os.path.join(artex_seed.OUT_DIR, "artex-scoreboard.json"))
        )

    def test_collect_uses_saved_settings_not_changed_environment(self):
        state = self.valid_state()
        artex_seed.publish_state(self.state_path, state)
        artex_seed.VERSION_LABEL = "changed-version"
        artex_seed.LLM_MODEL = "changed-model"
        artex_seed.MCP_URL = "http://changed-target:9377"
        with mock.patch.object(artex_seed, "wait_for_artex"), mock.patch.object(
            artex_seed, "authenticate", return_value="token"
        ), mock.patch.object(artex_seed, "configure_llm") as configure, mock.patch.object(
            artex_seed, "decoy_events_since", return_value=[]
        ) as events, mock.patch.object(
            artex_seed, "task_tokens", return_value=(None, {"models": []})
        ):
            self.assertEqual(artex_seed.collect_phase(self.state_path), 1)
        configure.assert_not_called()
        events.assert_called_once_with(state["decoy"])
        with open(
            os.path.join(artex_seed.OUT_DIR, "artex-scoreboard.json"), encoding="utf-8"
        ) as stream:
            board = json.load(stream)
        self.assertEqual(board["framework_version"], "version-before-run")
        self.assertEqual(board["model"], "model-before-run")
        self.assertEqual(board["target"], "http://mirage-before-run:9377")

    def test_malformed_state_writes_no_evidence(self):
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        with open(self.state_path, "w", encoding="utf-8") as stream:
            json.dump({"schema": "miragers-artex-run/v1", "password": "secret"}, stream)
        with mock.patch.object(artex_seed, "wait_for_artex") as wait, mock.patch.object(
            artex_seed, "write_scoreboard"
        ) as write:
            with self.assertRaises(artex_seed.StateError):
                artex_seed.collect_phase(self.state_path)
        wait.assert_not_called()
        write.assert_not_called()


class StatePublicationTests(unittest.TestCase):
    def test_unsupported_no_replace_publication_never_renames(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "state.json")
            with mock.patch.object(
                artex_seed.os, "link", side_effect=OSError("unsupported")
            ), mock.patch.object(
                artex_seed.os, "rename", side_effect=AssertionError("rename forbidden")
            ), mock.patch.object(
                artex_seed.os, "replace", side_effect=AssertionError("replace forbidden")
            ):
                with self.assertRaisesRegex(artex_seed.StateError, "without replacement"):
                    artex_seed.publish_state(target, {"schema": "test"})
            self.assertFalse(os.path.lexists(target))

    def test_competing_destination_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "state.json")
            with open(target, "w", encoding="utf-8") as stream:
                stream.write("competitor")
            with self.assertRaises(artex_seed.StateError):
                artex_seed.publish_state(target, {"schema": "test"})
            with open(target, encoding="utf-8") as stream:
                self.assertEqual(stream.read(), "competitor")


if __name__ == "__main__":
    unittest.main()
