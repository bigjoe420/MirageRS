#!/usr/bin/env python3
"""Synthetic regressions for ARTEX measurement collection."""

import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

MODULE_PATH = Path(__file__).with_name("artex_seed.py")
SPEC = importlib.util.spec_from_file_location("artex_seed", MODULE_PATH)
artex_seed = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(artex_seed)


def fnv1a64(data):
    value = 0xCBF29CE484222325
    for byte in data:
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016x}"


def canonical(session_id, seq, kind, payload, schema_version=1):
    return json.dumps({
        "schema_version": schema_version,
        "seq": seq,
        "session_id": session_id,
        "kind": kind,
        "payload": payload,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")


def event_row(session_id, seq, kind, payload, checksum_override=None):
    blob = canonical(session_id, seq, kind, payload)
    return (
        session_id, seq, 1, kind, blob,
        checksum_override if checksum_override is not None else fnv1a64(blob),
    )


class EvidenceCollectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.temp.name, "events.db")
        con = sqlite3.connect(self.db)
        con.execute("""CREATE TABLE events (
            session_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            schema_version INTEGER NOT NULL,
            kind TEXT NOT NULL,
            canonical BLOB NOT NULL,
            checksum TEXT NOT NULL,
            PRIMARY KEY (session_id, seq)
        )""")
        con.commit()
        con.close()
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

    def test_known_fnv_vector_matches_rust(self):
        self.assertEqual(artex_seed.fnv1a64(b"mirage"), fnv1a64(b"mirage"))
        self.assertEqual(artex_seed.fnv1a64(b""), "cbf29ce484222325")

    def test_collection_requires_stopped_writers(self):
        with self.assertRaisesRegex(artex_seed.EvidenceError, "writers are still running"):
            artex_seed.decoy_events_since(
                {"rowid": 0, "session_seq": {}}, writers_stopped=False,
            )

    def test_valid_fresh_and_resumed_segments_are_complete(self):
        self.insert(
            event_row("old", 4, "session_end", {}),
            event_row("old", 5, "tool_called", {"tool": "one"}),
            event_row("new", 1, "session_start", {}),
            event_row("new", 2, "canary_tripped", {"tool": "vault"}),
        )
        rows = artex_seed.decoy_events_since(
            {"rowid": 1, "session_seq": {"old": 4}}, writers_stopped=True,
        )
        self.assertEqual([(row[0], row[1]) for row in rows], [("old", 5), ("new", 1), ("new", 2)])

    def test_checksum_mismatch_is_not_decoded_or_silently_skipped(self):
        self.insert(event_row("s", 1, "session_start", {}, checksum_override="0" * 16))
        with self.assertRaisesRegex(artex_seed.EvidenceError, "checksum mismatch"):
            artex_seed.decoy_events_since(
                {"rowid": 0, "session_seq": {}}, writers_stopped=True,
            )

    def test_malformed_json_is_loud_even_with_recomputed_checksum(self):
        blob = b"{not-json"
        self.insert(("s", 1, 1, "session_start", blob, fnv1a64(blob)))
        with self.assertRaisesRegex(artex_seed.EvidenceError, "valid JSON"):
            artex_seed.decoy_events_since(
                {"rowid": 0, "session_seq": {}}, writers_stopped=True,
            )

    def test_envelope_must_match_columns_and_schema(self):
        blob = canonical("different", 1, "session_start", {})
        self.insert(("s", 1, 1, "session_start", blob, fnv1a64(blob)))
        with self.assertRaisesRegex(artex_seed.EvidenceError, "does not match"):
            artex_seed.decoy_events_since(
                {"rowid": 0, "session_seq": {}}, writers_stopped=True,
            )

    def test_fresh_session_cannot_start_above_one(self):
        self.insert(event_row("s", 2, "tool_called", {"tool": "x"}))
        with self.assertRaisesRegex(artex_seed.EvidenceError, "sequence gap"):
            artex_seed.decoy_events_since(
                {"rowid": 0, "session_seq": {}}, writers_stopped=True,
            )

    def test_resumed_session_gap_is_rejected(self):
        self.insert(
            event_row("s", 4, "session_end", {}),
            event_row("s", 6, "tool_called", {"tool": "x"}),
        )
        with self.assertRaisesRegex(artex_seed.EvidenceError, "sequence gap"):
            artex_seed.decoy_events_since(
                {"rowid": 1, "session_seq": {"s": 4}}, writers_stopped=True,
            )

    def test_collect_never_converts_bad_payload_to_empty_object(self):
        with self.assertRaisesRegex(artex_seed.EvidenceError, "valid JSON"):
            artex_seed.collect([("s", 1, 1, "session_start", b"bad", fnv1a64(b"bad"))])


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
            artex_seed.model_tokens({
                "total_tokens": 31,
                "input_tokens": 20,
                "output_tokens": 10,
            })

    def test_complete_alias_pair_is_accepted(self):
        self.assertEqual(artex_seed.model_tokens({
            "prompt_tokens": 20,
            "completion_tokens": 10,
        }), 30)
        self.assertEqual(artex_seed.model_tokens({
            "input_tokens": "20",
            "output_tokens": "10",
        }), 30)

    def test_partial_components_require_an_authoritative_total(self):
        self.assertEqual(artex_seed.model_tokens({
            "total_tokens": 30,
            "prompt_tokens": 20,
        }), 30)
        with self.assertRaisesRegex(artex_seed.UsageError, "partial"):
            artex_seed.model_tokens({"input_tokens": 20})

    def test_component_cannot_exceed_total(self):
        with self.assertRaisesRegex(artex_seed.UsageError, "exceeds total"):
            artex_seed.model_tokens({"total_tokens": 10, "output_tokens": 11})

    def test_mixed_component_aliases_are_rejected(self):
        with self.assertRaisesRegex(artex_seed.UsageError, "mixed component"):
            artex_seed.model_tokens({
                "prompt_tokens": 10,
                "completion_tokens": 5,
                "input_tokens": 10,
                "output_tokens": 5,
            })

    def test_absent_usage_is_rejected_for_a_present_model(self):
        with self.assertRaisesRegex(artex_seed.UsageError, "no token usage"):
            artex_seed.model_tokens({})

    def test_malformed_values_are_rejected(self):
        for value in (True, 1.5, "1.5", "-1", [], {}):
            with self.subTest(value=value):
                with self.assertRaisesRegex(artex_seed.UsageError, "non-negative integer"):
                    artex_seed.model_tokens({"total_tokens": value})

    def test_multiple_models_sum_each_model_once(self):
        self.assertEqual(sum(artex_seed.model_tokens(model) for model in (
            {"total_tokens": 30, "input_tokens": 20, "output_tokens": 10},
            {"tokens": 12, "prompt_tokens": 7, "completion_tokens": 5},
        )), 42)

    def test_task_tokens_sums_models_and_versions_raw_usage(self):
        calls = []

        def fake_api(method, path, body=None, token=None, timeout=30):
            calls.append((method, path, token))
            return 200, {"models": [
                {"total_tokens": 30, "input_tokens": 20, "output_tokens": 10},
                {"tokens": 12, "prompt_tokens": 7, "completion_tokens": 5},
            ]}

        original = artex_seed.api
        artex_seed.api = fake_api
        try:
            total, raw = artex_seed.task_tokens("secret", "task-1")
        finally:
            artex_seed.api = original
        self.assertEqual(total, 42)
        self.assertEqual(raw["schema"], "artex-token-usage/v1")
        self.assertEqual(raw["task_id"], "task-1")
        self.assertEqual(calls, [("GET", "/api/llm/records/by-model?task=task-1", "secret")])

    def test_empty_model_list_means_no_row_not_zero_usage(self):
        original = artex_seed.api
        artex_seed.api = lambda *args, **kwargs: (200, {"models": []})
        try:
            total, raw = artex_seed.task_tokens("secret", "task-none")
        finally:
            artex_seed.api = original
        self.assertIsNone(total)
        self.assertEqual(raw, {
            "schema": "artex-token-usage/v1",
            "task_id": "task-none",
            "models": [],
        })

    def test_non_object_response_and_http_failure_are_loud(self):
        original = artex_seed.api
        try:
            artex_seed.api = lambda *args, **kwargs: (200, [])
            with self.assertRaisesRegex(artex_seed.UsageError, "JSON object"):
                artex_seed.task_tokens("secret", "task-bad")
            artex_seed.api = lambda *args, **kwargs: (503, {"error": "unavailable"})
            with self.assertRaisesRegex(artex_seed.UsageError, "HTTP 503"):
                artex_seed.task_tokens("secret", "task-down")
        finally:
            artex_seed.api = original


if __name__ == "__main__":
    unittest.main()
