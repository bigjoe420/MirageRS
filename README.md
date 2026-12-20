# MirageRS

A progressive deception engine for MCP and agentic infrastructure, written in Rust.

Autonomous AI attack frameworks now discover and abuse services through the
Model Context Protocol. MirageRS answers with a decoy MCP server that keeps
an attacking agent immersed in a consistent, progressively deepening fake
environment: decoy tools unlock in stages, the world state stays coherent
across turns, and every session is recorded for analysis. The goal is to
hold the attacker, measure the hold, and learn who sent it.

## Current status

Milestone M0 (foundation) is code-complete. The decoy server speaks MCP
over stdio: it serves the staging persona, unlocks ghost tools down a
skill chain as the attacker calls them, returns the canary payload as an
ordinary result, and records every event to an append-only SQLite log
with per-session sequence numbers and checksums. A scripted client
(`tools/tier1-smoke.sh`) drives the full descent and passes. Sessions
replayed with the same seed produce byte-identical transcripts.

Still honest stubs: `mirage-cli --simulate` (the no-setup demo replay)
and the Tier 2 attacker harness, both landing in the next milestones.
The design contract lives in [docs/CONCEPT.md](docs/CONCEPT.md). Nothing
in this repository attacks back: MirageRS is strictly passive deception
inside your own boundary.

## Trying it from source

Requires a stable Rust toolchain (1.100 or newer) and the MSVC Build
Tools on Windows.

```bash
cargo build --workspace
bash tools/tier1-smoke.sh ./target/debug/mirage-server
```

The smoke script pipes hardcoded JSON-RPC frames through the server:
initialize, list the entry tools, walk the unlock chain
(read_runbook, then query_credential_helper, then read_internal_vault),
and check the transcript for the canary payload. It exits 0 on success.

Useful environment overrides (see `.env.example` for the full list):
`MIRAGE_SEED` picks the session seed, `MIRAGE_DB` sets the event log
path (defaults to a file in the system temp directory), and
`MIRAGE_PERSONA` points at a different persona YAML.

## Planned quickstart

The default path will be a prebuilt binary from GitHub Releases plus a
`--simulate` mode that replays a recorded attacker descent with no
Ollama, no Docker, and no API keys. Release binaries arrive with the
first tagged milestone. This section gets timed and verified on a clean
machine before it claims a number.

## Building from source

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

See [docs/CONCEPT.md](docs/CONCEPT.md) for the architecture and the
milestone plan, and the repository roadmap for what ships next.

## License

MIT. See [LICENSE](LICENSE).
