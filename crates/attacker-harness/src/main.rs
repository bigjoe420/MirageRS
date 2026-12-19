//! Tier 2 attacker harness: a small local model (Ollama) driven as an
//! automated security scanner against the decoy server. Also the
//! benchmark runner behind the Mirage Scoreboard (M2).
//!
//! Scaffold stub: the loop design (docs/CONCEPT.md section 6) is
//! fetch tools/list, choose a call, feed the response back, re-fetch on
//! notifications/tools/list_changed. The Ollama dependency is not
//! installed on the build host yet, so this binary says so honestly
//! instead of failing halfway through a session.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    eprintln!(
        "attacker-harness: needs a local Ollama instance (OLLAMA_HOST, model from \
         MIRAGE_ATTACKER_MODEL). Ollama is not installed on this machine yet; the \
         install decision is an open owner item in the roadmap. Nothing was run."
    );
    ExitCode::from(2)
}
