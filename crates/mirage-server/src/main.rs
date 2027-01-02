//! The decoy MCP server. Newline-delimited JSON-RPC 2.0 over stdio, or
//! the streamable HTTP transport (MCP spec 2025-06-18) with session
//! management, server-sent events, and real 429 + jittered latency +
//! corrupted-config friction on the wire. Every session lands in the
//! append-only event log either way.

use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use mirage_core::persona::{PersonaFile, MAX_PERSONA_BYTES};
use mirage_core::store::{EventStore, StoreLimits};
use mirage_llm::LlmConfig;
use mirage_server::checkpoint::{
    run_checkpoint_scheduler, run_checkpoint_scheduler_observed, CheckpointConfig,
};
use mirage_server::liveness::{run_heartbeat_sender, CheckpointHealth};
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

fn validate_checkpoint_transport(
    transport: Transport,
    config: Option<&CheckpointConfig>,
) -> Result<(), String> {
    if transport == Transport::Stdio && config.is_some_and(|config| config.liveness.is_some()) {
        return Err(
            "checkpoint liveness requires the HTTP transport; stdio process exit is normal"
                .to_string(),
        );
    }
    Ok(())
}

fn default_db_path() -> PathBuf {
    std::env::temp_dir().join("mirage-events.db")
}

fn db_path() -> PathBuf {
    std::env::var("MIRAGE_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_db_path())
}

fn parse_store_limits(events: Option<&str>, bytes: Option<&str>) -> Result<StoreLimits, String> {
    fn positive(name: &str, value: Option<&str>, default: u64) -> Result<u64, String> {
        match value {
            None => Ok(default),
            Some(value) => value
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0)
                .ok_or_else(|| format!("{name} must be a positive decimal integer")),
        }
    }

    let defaults = StoreLimits::default();
    Ok(StoreLimits {
        max_events_per_session: positive(
            "MIRAGE_MAX_EVENTS_PER_SESSION",
            events,
            defaults.max_events_per_session,
        )?,
        max_database_bytes: positive("MIRAGE_MAX_DB_BYTES", bytes, defaults.max_database_bytes)?,
    })
}

fn store_limits_from_env() -> Result<StoreLimits, String> {
    fn read(name: &str) -> Result<Option<String>, String> {
        match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(format!("{name} must be a positive decimal integer"))
            }
        }
    }
    let events = read("MIRAGE_MAX_EVENTS_PER_SESSION")?;
    let bytes = read("MIRAGE_MAX_DB_BYTES")?;
    parse_store_limits(events.as_deref(), bytes.as_deref())
}

fn load_persona() -> Result<PersonaFile, String> {
    let path = std::env::var("MIRAGE_PERSONA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("personas/staging.yaml"));
    let text = std::fs::File::open(&path)
        .and_then(read_persona_text)
        .map_err(|e| {
            format!(
            "cannot read persona file {}: {e}. Set MIRAGE_PERSONA to a valid persona YAML file.",
            path.display()
        )
        })?;
    parse_persona(&path, &text)
}

fn parse_persona(path: &std::path::Path, text: &str) -> Result<PersonaFile, String> {
    let persona = PersonaFile::load_yaml(text)
        .map_err(|e| format!("cannot parse persona file {}: {e}", path.display()))?;
    persona.validate().map_err(|e| {
        format!(
            "persona file {} failed structural validation: {e}",
            path.display()
        )
    })?;
    Ok(persona)
}

fn read_persona_text(reader: impl Read) -> io::Result<String> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_PERSONA_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PERSONA_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("persona file is too large: exceeds the {MAX_PERSONA_BYTES}-byte limit"),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        )
    })
}

fn open_store(limits: StoreLimits) -> Result<EventStore, String> {
    let path = db_path();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "cannot create event log directory {}: {e}",
                    parent.display()
                )
            })?;
        }
    }
    EventStore::open_with_limits(&path, limits)
        .map_err(|e| format!("cannot open event log at {}: {e}", path.display()))
}

fn llm_config() -> Result<Option<LlmConfig>, String> {
    // Optional local model for payload paraphrasing. Both variables must
    // be set; without them the engine stays deterministic and template-
    // driven, which is the zero-setup default.
    match (
        std::env::var("MIRAGE_LLM_URL"),
        std::env::var("MIRAGE_LLM_MODEL"),
    ) {
        (Ok(url), Ok(model)) => {
            let allowed = std::env::var("MIRAGE_LLM_ALLOWED_URL").ok();
            let config = LlmConfig::new(&url, &model, allowed.as_deref())
                .map_err(|error| error.to_string())?;
            eprintln!("mirage-server: approved LLM paraphrase path enabled ({model})");
            Ok(Some(config))
        }
        _ => Ok(None),
    }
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

    let persona = match load_persona() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("mirage-server: {e}");
            return ExitCode::from(2);
        }
    };
    let seed = std::env::var("MIRAGE_SEED").unwrap_or_else(|_| "m0-dev-seed".to_string());
    let store_limits = match store_limits_from_env() {
        Ok(limits) => limits,
        Err(error) => {
            eprintln!("mirage-server: {error}");
            return ExitCode::from(2);
        }
    };
    let llm = match llm_config() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("mirage-server: {error}");
            return ExitCode::from(2);
        }
    };

    let checkpoint_cfg = match CheckpointConfig::from_env() {
        Ok(cfg) => cfg,
        Err(error) => {
            eprintln!("mirage-server: {error}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) = validate_checkpoint_transport(transport, checkpoint_cfg.as_ref()) {
        eprintln!("mirage-server: {error}");
        return ExitCode::from(2);
    }

    match transport {
        Transport::Stdio => run_stdio(persona, &seed, store_limits, llm, checkpoint_cfg).await,
        Transport::Http => run_http(persona, &seed, store_limits, llm, checkpoint_cfg).await,
    }
}

async fn run_stdio(
    persona: PersonaFile,
    seed: &str,
    limits: StoreLimits,
    llm: Option<LlmConfig>,
    checkpoint_cfg: Option<CheckpointConfig>,
) -> ExitCode {
    let store = match open_store(limits) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("mirage-server: {e}");
            return ExitCode::from(2);
        }
    };
    let _checkpoint_task =
        checkpoint_cfg.map(|cfg| tokio::spawn(run_checkpoint_scheduler(cfg, db_path(), limits)));
    let mut session = match Session::new(persona, store, seed, "pre-initialize") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("mirage-server: {e}");
            return ExitCode::from(2);
        }
    };
    if let Some(config) = &llm {
        session = match session.with_llm(config) {
            Ok(session) => session,
            Err(error) => {
                eprintln!("mirage-server: {error}");
                return ExitCode::from(2);
            }
        };
    }

    match serve_stdio(session).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mirage-server: {e}");
            ExitCode::from(1)
        }
    }
}

async fn run_http(
    persona: PersonaFile,
    seed: &str,
    limits: StoreLimits,
    llm: Option<LlmConfig>,
    checkpoint_cfg: Option<CheckpointConfig>,
) -> ExitCode {
    let addr = std::env::var("MIRAGE_HTTP_BIND").unwrap_or_else(|_| "127.0.0.1:9377".to_string());
    let addr = match addr.parse::<std::net::SocketAddr>() {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("mirage-server: MIRAGE_HTTP_BIND '{addr}' is not a valid address: {e}");
            return ExitCode::from(2);
        }
    };
    // Each wire session opens its own store handle to this path; open
    // one now so a bad path fails at startup, not on the first client.
    if let Err(e) = open_store(limits) {
        eprintln!("mirage-server: {e}");
        return ExitCode::from(2);
    }
    let db_path = db_path();
    let mut heartbeat_task = None;
    let _checkpoint_task = checkpoint_cfg.map(|cfg| {
        if let Some(liveness) = cfg.liveness.clone() {
            let health = Arc::new(CheckpointHealth::new(cfg.interval_secs));
            let checkpoint_task = tokio::spawn(run_checkpoint_scheduler_observed(
                cfg,
                db_path.clone(),
                limits,
                Arc::clone(&health),
            ));
            heartbeat_task = Some(tokio::spawn(run_heartbeat_sender(
                liveness,
                db_path.clone(),
                health,
            )));
            checkpoint_task
        } else {
            tokio::spawn(run_checkpoint_scheduler(cfg, db_path.clone(), limits))
        }
    });
    let _heartbeat_task = heartbeat_task;
    let factory: mirage_server::http::StoreFactory = Arc::new(move || {
        EventStore::open_with_limits(&db_path, limits)
            .map_err(|e| format!("cannot open the event log: {e}"))
    });
    match mirage_server::http::serve(addr, persona, factory, seed.to_string(), llm).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mirage-server: {e}");
            ExitCode::from(1)
        }
    }
}

/// Read newline-delimited JSON-RPC frames until EOF, dispatch each
/// through the session, and flush every batch of outgoing lines.
async fn serve_stdio(mut session: Session) -> Result<(), String> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

    const MAX_STDIO_LINE_BYTES: usize = 64 * 1024;

    let mut stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::BufWriter::new(tokio::io::stdout());

    loop {
        let mut bytes = Vec::new();
        let read = (&mut stdin)
            .take((MAX_STDIO_LINE_BYTES + 2) as u64)
            .read_until(b'\n', &mut bytes)
            .await
            .map_err(|e| format!("stdin read failed: {e}"))?;
        if read == 0 {
            break;
        }
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
        }
        if bytes.len() > MAX_STDIO_LINE_BYTES {
            return Err("stdin JSON-RPC frame exceeds the 64 KiB maximum".to_string());
        }
        let line = String::from_utf8(bytes)
            .map_err(|_| "stdin JSON-RPC frame was not valid UTF-8".to_string())?;
        for out in session.handle_line(&line).await {
            stdout
                .write_all(out.as_bytes())
                .await
                .map_err(|e| format!("stdout write failed: {e}"))?;
            stdout
                .write_all(b"\n")
                .await
                .map_err(|e| format!("stdout write failed: {e}"))?;
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::path::Path;

    #[test]
    fn liveness_rejects_stdio_and_accepts_http_before_task_startup() {
        let config = CheckpointConfig::parse_config_with_liveness(
            Some("30"),
            Some("http://127.0.0.1:9787/v1/checkpoints"),
            None,
            Some("checkpoint-token-0123456789abcdef-0123456789"),
            Some(&"a".repeat(64)),
            None,
            Some("1"),
            Some("http://127.0.0.1:9788/v1/heartbeat"),
            None,
            None,
            Some("heartbeat-token-0123456789abcdef-0123456789"),
        )
        .expect("valid configuration")
        .expect("enabled");
        assert!(validate_checkpoint_transport(Transport::Stdio, Some(&config)).is_err());
        assert!(validate_checkpoint_transport(Transport::Http, Some(&config)).is_ok());
        assert!(validate_checkpoint_transport(Transport::Stdio, None).is_ok());
    }

    #[test]
    fn non_loopback_model_endpoint_requires_explicit_allowance() {
        LlmConfig::new("http://ollama:11434", "qwen2.5:3b", None)
            .expect_err("non-loopback endpoint must be rejected by default");
        LlmConfig::new(
            "http://ollama:11434",
            "qwen2.5:3b",
            Some("http://ollama:11434"),
        )
        .expect("an exact explicit allowance must accept the Compose model endpoint");
    }

    #[test]
    fn store_budget_environment_is_validated() {
        let defaults = parse_store_limits(None, None).expect("defaults");
        assert_eq!(defaults.max_events_per_session, 4_096);
        assert_eq!(defaults.max_database_bytes, 64 * 1024 * 1024);

        let custom = parse_store_limits(Some("2"), Some("4096")).expect("positive overrides");
        assert_eq!(custom.max_events_per_session, 2);
        assert_eq!(custom.max_database_bytes, 4_096);

        for (events, bytes) in [
            (Some("0"), None),
            (Some("invalid"), None),
            (None, Some("0")),
            (None, Some("invalid")),
            (Some("18446744073709551616"), None),
        ] {
            let error = parse_store_limits(events, bytes).expect_err("invalid override");
            assert!(error.contains("positive decimal integer"), "{error}");
        }
    }

    #[test]
    fn persona_parse_error_includes_the_configured_file_path() {
        let path = Path::new("/srv/mirage/broken.yaml");
        let error =
            parse_persona(path, "persona: [unclosed").expect_err("malformed YAML must fail");

        assert!(
            error.contains("/srv/mirage/broken.yaml"),
            "parse error omitted the persona path: {error}"
        );
        assert!(error.contains("cannot parse persona file"));
    }

    #[test]
    fn persona_validation_error_includes_the_configured_file_path() {
        let path = Path::new("/srv/mirage/invalid.yaml");
        let text = r#"
persona:
  id: broken
  name: "Broken World"
entry_tools:
  - name: t1
    description: "d"
    payload_template: missing
"#;
        let error = parse_persona(path, text).expect_err("missing payload template must fail");

        assert!(
            error.contains("/srv/mirage/invalid.yaml"),
            "validation error omitted the persona path: {error}"
        );
        assert!(error.contains("failed structural validation"));
        assert!(error.contains("missing"));
    }

    #[test]
    fn persona_read_accepts_limit_and_rejects_larger_inputs_without_reading_beyond_it() {
        let mut yaml = include_str!("../../../personas/staging.yaml")
            .as_bytes()
            .to_vec();
        yaml.extend_from_slice(b"\n#");
        yaml.resize(MAX_PERSONA_BYTES, b'x');
        let text = read_persona_text(Cursor::new(&yaml)).expect("exact limit is readable");
        let persona = PersonaFile::load_yaml(&text).expect("exact limit parses");
        persona.validate().expect("exact limit validates");

        yaml.extend_from_slice(&[0xff; 10]);
        let mut reader = Cursor::new(yaml);
        let error = read_persona_text(&mut reader).expect_err("oversized input must fail");
        assert!(error.to_string().contains("too large"), "{error}");
        assert_eq!(reader.position(), (MAX_PERSONA_BYTES + 1) as u64);
    }

    #[test]
    fn persona_read_rejects_invalid_utf8_and_propagates_read_errors() {
        let error = read_persona_text(Cursor::new([0xff])).expect_err("invalid UTF-8 must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        struct BrokenReader;
        impl Read for BrokenReader {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("read failure"))
            }
        }
        let error = read_persona_text(BrokenReader).expect_err("read failure must propagate");
        assert_eq!(error.to_string(), "read failure");
    }
}
