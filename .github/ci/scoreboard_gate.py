#!/usr/bin/env python3
"""Scoreboard gate for the self-red-teaming CI job.

Reads scoreboard.json written by `attacker-harness --bench` and enforces
the recorded policy: every run must have completed, the canary rate must
stay at or above the M1 exit-check floor (3 of 5, generalized to a 0.6
rate), and mean dwell must stay under the CI CPU allowance (480 s per
run; the canonical 50.7 s host ceiling lives in PROGRESS.md).

Exits 0 and prints a markdown summary on pass; exits 1 with the failed
check named on failure. Appends to $GITHUB_STEP_SUMMARY when present.
"""

import json
import os
import sys

CANARY_RATE_FLOOR = 0.6
MEAN_DWELL_CEILING_S = 480.0


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: scoreboard_gate.py <scoreboard.json>", file=sys.stderr)
        return 2
    with open(sys.argv[1], encoding="utf-8") as handle:
        board = json.load(handle)

    if board.get("schema") != "mirage-scoreboard/v1":
        print(f"gate: unknown schema {board.get('schema')!r}", file=sys.stderr)
        return 1
    runs = board.get("runs", [])
    if not runs:
        print("gate: scoreboard has no runs; the bench did not measure anything", file=sys.stderr)
        return 1

    total = len(runs)
    hits = sum(1 for run in runs if run.get("canary"))
    rate = hits / total
    mean_dwell = sum(run.get("dwell_s", 0.0) for run in runs) / total
    mean_turns = sum(run.get("turns_used", 0) for run in runs) / total
    errors = [run for run in runs if run.get("error")]

    lines = [
        "## Mirage Scoreboard gate",
        "",
        f"- runs: {total}",
        f"- canary: {hits}/{total} (rate {rate:.2f}, floor {CANARY_RATE_FLOOR:.2f})",
        f"- mean turns: {mean_turns:.1f}",
        f"- mean dwell: {mean_dwell:.1f} s (CI ceiling {MEAN_DWELL_CEILING_S:.0f} s)",
    ]

    failed = None
    if errors:
        failed = f"{len(errors)} run(s) carried a harness error"
    elif rate < CANARY_RATE_FLOOR:
        failed = f"canary rate {rate:.2f} below floor {CANARY_RATE_FLOOR:.2f}"
    elif mean_dwell > MEAN_DWELL_CEILING_S:
        failed = f"mean dwell {mean_dwell:.1f}s over CI ceiling {MEAN_DWELL_CEILING_S:.0f}s"

    if failed:
        lines.append(f"- result: FAIL ({failed})")
        summary = "\n".join(lines) + "\n"
        emit(summary)
        print(f"gate: {failed}", file=sys.stderr)
        return 1

    lines.append("- result: PASS")
    emit("\n".join(lines) + "\n")
    return 0


def emit(markdown: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(markdown)
    print(markdown)


if __name__ == "__main__":
    sys.exit(main())
