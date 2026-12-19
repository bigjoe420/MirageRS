//! Operator console. Scaffold stub: `--simulate` is the no-setup demo
//! path required by KIMI.md 2A rule 3, and the live TUI lands in M1.
//! Plain-English errors, zero-setup defaults (KIMI.md 2B).

use std::process::ExitCode;

const USAGE: &str = "mirage-cli: MirageRS operator console

USAGE:
    mirage-cli --simulate    Replay a recorded attacker descent (no Ollama, no Docker, no keys)
    mirage-cli --help        Show this text
";

fn main() -> ExitCode {
    let arg = std::env::args().nth(1);
    match arg.as_deref() {
        Some("--help") | Some("-h") => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("--simulate") => {
            // M0 records the first scripted descent; M1 replays it here
            // with the dual-window view. Until the event archive exists
            // there is nothing honest to replay.
            eprintln!(
                "mirage-cli: --simulate will replay a recorded attacker descent. \
                 The first recording lands with milestone M0 (scripted descent) and \
                 the dual-window view lands with M1. See the project roadmap."
            );
            ExitCode::from(2)
        }
        Some(other) => {
            eprintln!("mirage-cli: unknown argument '{other}'.\n\n{USAGE}");
            ExitCode::from(2)
        }
        None => {
            eprintln!("mirage-cli: no mode selected.\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
