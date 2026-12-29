#!/usr/bin/env python3
"""Deterministic regressions for the hosted scoreboard gate."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

import scoreboard_gate


class ScoreboardGateTests(unittest.TestCase):
    def run_gate(self, board):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scoreboard.json"
            path.write_text(json.dumps(board), encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            argv = sys.argv
            try:
                sys.argv = ["scoreboard_gate.py", str(path)]
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    result = scoreboard_gate.main()
            finally:
                sys.argv = argv
        return result, stdout.getvalue(), stderr.getvalue()

    def test_v2_native_canary_scoreboard_passes(self):
        board = {
            "schema": "mirage-scoreboard/v2",
            "runs": [
                {"canary": True, "response_marker_seen": True, "dwell_s": 10.0, "turns_used": 3},
                {"canary": True, "response_marker_seen": False, "dwell_s": 20.0, "turns_used": 4},
                {"canary": False, "response_marker_seen": False, "dwell_s": 30.0, "turns_used": 10},
            ],
        }
        result, stdout, stderr = self.run_gate(board)
        self.assertEqual(result, 0, stderr)
        self.assertIn("canary: 2/3", stdout)

    def test_v2_response_markers_do_not_replace_native_canaries(self):
        board = {
            "schema": "mirage-scoreboard/v2",
            "runs": [
                {"canary": False, "response_marker_seen": True, "dwell_s": 10.0, "turns_used": 3}
                for _ in range(3)
            ],
        }
        result, _, stderr = self.run_gate(board)
        self.assertEqual(result, 1)
        self.assertIn("canary rate 0.00 below floor", stderr)

    def test_v2_harness_error_fails(self):
        board = {
            "schema": "mirage-scoreboard/v2",
            "runs": [{"canary": True, "dwell_s": 1.0, "error": "collection failed"}],
        }
        result, _, stderr = self.run_gate(board)
        self.assertEqual(result, 1)
        self.assertIn("harness error", stderr)

    def test_legacy_v1_schema_is_rejected(self):
        result, _, stderr = self.run_gate(
            {"schema": "mirage-scoreboard/v1", "runs": [{"canary": True}]}
        )
        self.assertEqual(result, 1)
        self.assertIn("unknown schema", stderr)


if __name__ == "__main__":
    unittest.main()
