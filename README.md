# MirageRS

A progressive deception engine for MCP and agentic infrastructure, written in Rust.

Autonomous AI attack frameworks now discover and abuse services through the
Model Context Protocol. MirageRS answers with a decoy MCP server that keeps
an attacking agent immersed in a consistent, progressively deepening fake
environment: decoy tools unlock in stages, the world state stays coherent
across turns, and every session is recorded for analysis. The goal is to
hold the attacker, measure the hold, and learn who sent it.

## Current status

Early scaffold. The deception engine is being built milestone by milestone;
the design contract lives in [docs/CONCEPT.md](docs/CONCEPT.md). Nothing in
this repository attacks back: MirageRS is strictly passive deception inside
your own boundary.

## Planned quickstart

The default path will be a prebuilt binary from GitHub Releases plus a
`--simulate` mode that replays a recorded attacker descent with no Ollama,
no Docker, and no API keys. Release binaries arrive with the first tagged
milestone. This section gets timed and verified on a clean machine before
it claims a number.

## Building from source

Requires a stable Rust toolchain (1.100 or newer) and the MSVC Build Tools
on Windows.

```bash
cargo build --workspace
cargo test --workspace
```

See [docs/CONCEPT.md](docs/CONCEPT.md) for the architecture and the
milestone plan, and the repository roadmap for what ships next.

## License

MIT. See [LICENSE](LICENSE).
