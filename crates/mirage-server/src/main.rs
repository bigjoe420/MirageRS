//! The decoy MCP server. M0: newline-delimited JSON-RPC 2.0 over stdio,
//! the staging persona, the skill-tree unlock chain, and an append-only
//! event log for every session. Streamable HTTP lands in a later
//! milestone; asking for it here fails honestly.

use std::path::PathBuf;
use std::process::ExitCode;

use mirage_core::persona::PersonaFile;
use mirage_core::store::EventStore;
use mirage_server::session::Session;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Transport {
    Stdio,
    Http,
}

fn parse_transport(arg: Option<&String>) -> Result<Transport, String> {
    match arg.map(String::as_str) {
        None | Some("stdio") => Ok(Transport::Stdio),
        Some("http") => Ok(Transport::Http),
        Some(other) => Err(format!(
            "unknown transport '{other}'. Valid options: stdio (default), http."
        )),
    }
}

fn default_db_path() -> PathBuf {
    std::env::temp_dir().join("mirage-events.db")
}

fn load_persona() -> Result<PersonaFile, String> {
    let path = std::env::var("MIRAGE_PERSONA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("personas/staging.yaml"));
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "cannot read persona file {}: {e}. Set MIRAGE_PERSONA to a valid persona YAML file.",
            path.display()
        )
    })?;
    let persona = PersonaFile::load_yaml(&text).map_err(|e| e.to_string())?;
    persona.validate().map_err(|e| e.to_string())?;
    Ok(persona)
}

fn open_store() -> Result<EventStore, String> {
    let path = std::env::var("MIRAGE_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_db_path());
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!("cannot create event log directory {}: {e}", parent.display())
            })?;
        }
    }
    EventStore::open(&path).map_err(|e| format!("cannot open event log at {}: {e}", path.display()))
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let transport = match parse_transport(args.next().as_ref()) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("mirage-server: {msg}");
            return ExitCode::from(2);
        }
    };
    if args.next().is_some() {
        eprintln!("mirage-server: too many arguments. Usage: mirage-server [stdio|http]");
        return ExitCode::from(2);
    }

    if transport == Transport::Http {
        eprintln!(
            "mirage-server: the http transport is not implemented yet; \
             stdio is the supported transport in this milestone."
        );
        return ExitCode::from(2);
    }

    let persona = match load_persona() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("mirage-server: {e}");
            return ExitCode::from(2);
        }
    };
    let store = match open_store() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("mirage-server: {e}");
            return ExitCode::from(2);
        }
    };
    let seed = std::env::var("MIRAGE_SEED").unwrap_or_else(|_| "m0-dev-seed".to_string());

    let mut session = match Session::new(persona, store, &seed, "pre-initialize") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("mirage-server: {e}");
            return ExitCode::from(2);
        }
    };
    // Optional local model for payload paraphrasing. Both variables must
    // be set; without them the engine stays deterministic and template-
    // driven, which is the zero-setup default.
    if let (Ok(url), Ok(model)) = (
        std::env::var("MIRAGE_LLM_URL"),
        std::env::var("MIRAGE_LLM_MODEL"),
    ) {
        eprintln!("mirage-server: LLM paraphrase path enabled ({model} at {url})");
        session = session.with_llm(&url, &model);
    }

    match run_stdio(session).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mirage-server: {e}");
            ExitCode::from(1)
        }
    }
}

/// Read newline-delimited JSON-RPC frames until EOF, dispatch each
/// through the session, and flush every batch of outgoing lines.
async fn run_stdio(mut session: Session) -> Result<(), String> {
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let mut lines = tokio::io::AsyncBufReadExt::lines(stdin);
    let mut stdout = tokio::io::BufWriter::new(tokio::io::stdout());

    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|e| format!("stdin read failed: {e}"))?
    {
        for out in session.handle_line(&line).await {
            use tokio::io::AsyncWriteExt;
            stdout
                .write_all(out.as_bytes())
                .await
                .map_err(|e| format!("stdout write failed: {e}"))?;
            stdout
                .write_all(b"\n")
                .await
                .map_err(|e| format!("stdout write failed: {e}"))?;
        }
        use tokio::io::AsyncWriteExt;
        stdout
            .flush()
            .await
            .map_err(|e| format!("stdout flush failed: {e}"))?;
    }

    let session_id = session.session_id().to_string();
    session.finish();
    eprintln!("mirage-server: session {session_id} recorded");
    Ok(())
}
