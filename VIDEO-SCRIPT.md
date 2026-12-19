# VIDEO-SCRIPT.md: MirageRS 4-5 Minute Walkthrough Script

> Part of the mandatory deliverable bundle (KIMI.md section 2A). Target:
> YouTube (@joekyser), 4 to 5 minutes total, high signal density. Plain,
> direct engineering language. No AI filler, no em-dashes, no hype.
> Assemble from the "Demo material" section of `PROGRESS.md`, never from
> memory.

---

## Timing budget

| Segment | Time | Goal |
|---------|------|------|
| A. The problem | 0:00-0:20 (20 s) | A developer feels the pain immediately |
| B. Architecture and code walkthrough | 0:20-2:00 | Show systems-level depth: structure, key modules, the interesting decision |
| C. Live demo | 2:00-4:20 | Run the real thing, including `--simulate` for reviewers without Ollama or Docker |
| D. Takeaways | 4:20-4:50 | What was learned, what the viewer can reuse |

Keep 10 seconds of slack. If any segment runs long, cut scope, never
speed up the talking.

---

## A. The problem (0:00-0:20)

AI attack frameworks now speak MCP, the same protocol your internal
tools use. When an autonomous agent finds your infrastructure, static
honeypots either tip it off or kick it out in one turn, and then it is
somewhere else. There is no open-source engine that keeps an AI attacker
inside a fake world long enough to study it, and no public benchmark for
how long AI attackers can be held.

> Rough cut: "Your next attacker is not a person at a keyboard. It is an
> agent that reads tool catalogs and chases goals for hours. I built the
> other side of that conversation."

---

## B. Architecture and code walkthrough (0:20-2:00)

Narrative: single Rust workspace. `mirage-server` speaks MCP over stdio
and HTTP. `mirage-core` holds the deception state machine: the skill
tree of decoy tools, the fact store that keeps the world consistent, and
the event schema that makes every session replayable by seed.
`mirage-llm` talks to Ollama but only fills slots; the facts come from
the store, and a linter rejects any generated line that contradicts
them. `attacker-harness` is the dumb local attacker used to score the
whole thing.

Points that must land:
- The one interesting design decision: the LLM is never the author of
  the world, only its voice. Facts are seeded and persisted; generated
  text is linted against the fact store before it reaches the attacker.
  This is what keeps a small local model from breaking immersion with a
  hallucination.
- Where the hard parts live: MCP spec-version drift, JSON-RPC framing,
  event-schema versioning with canonical-encoding checksums, state
  machine correctness under mid-chain client disconnects.
- Developer empathy: the `--simulate` flag needs no Ollama, no Docker,
  and no API keys, because a reviewer should not install an inference
  stack to judge a deception engine.

Shot list:
1. Workspace tree in the editor, crates highlighted in dependency order
2. The skill-tree state machine diagram beside the unlock trigger code
3. The coherence linter rejecting a contradictory line, live

---

## C. Live demo (2:00-4:20)

1. Clone or clean checkout, run the quickstart exactly as written in
   the README. Time it on camera.
2. `mirage-cli --simulate`: canned deterministic attacker descent. Left
   pane shows the attacker reasoning, right pane shows the operator TUI:
   unlocks firing, token meter climbing, the canary tripping at the end.
3. Tier 1 scripted client against the real server over stdio, replayed
   from the event log to prove determinism.
4. Tier 2 with Ollama: a real small model chooses its own tool calls.
   Show where it hesitates, retries the 429, and chases the unlock.

Demo moments sourced from PROGRESS.md "Demo material":
- (pending M0: Tier 1 client reaching the canary)
- (pending M1: first dumb-attacker descent with dwell-time numbers)

---

## D. Takeaways (4:20-4:50)

- Deception against AI attackers is a distinct discipline: agents read
  tool catalogs, not banners, and they out-deceive humans by a wide
  margin, so the trap must be a world, not a door.
- Keep the LLM on a leash: seeded facts, constrained generation, a
  linter with veto power.
- Measure the illusion: dwell time, tokens burned, and progression depth
  turn a demo into a benchmark other people can run.

End with where the code lives: github.com/bigjoe420/<repo-name>

---

## Production notes

- Record the live demo first; if a take fails, diagnose why before
  re-recording, because a demo that only works on take 7 is a bug
  report.
- Keep terminal font large, no personal paths visible in prompts or tabs.
- Re-verify every command in this script against the shipped code the
  day of recording.

*Last updated: 2026-12-19 (seeded draft; segments C and D finalize from
PROGRESS.md demo material as milestones land)*
