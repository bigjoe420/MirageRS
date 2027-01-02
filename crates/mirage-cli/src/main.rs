//! Operator console. `--simulate` is the no-setup demo path (KIMI.md
//! 2A rule 3): it drives the real session engine through the canned
//! Tier 1 descent against an in-memory event store, then renders what
//! happened from the recorded events. Deterministic, no Ollama, no
//! Docker, no keys. `--tail` is the live view against a running
//! server's event log.

use std::process::ExitCode;

use mirage_core::persona::PersonaFile;
use mirage_core::store::EventStore;
use mirage_core::EventKind;
use mirage_server::session::Session;

mod checkpoint;
mod detection;
mod issuer;
mod liveness;
mod tail;

const USAGE: &str = "mirage-cli: MirageRS operator console

USAGE:
    mirage-cli --simulate                          Replay a canned attacker descent (no Ollama, no Docker, no keys)
    mirage-cli --tail [--session ID]               Live view of a session in the shared event log (MIRAGE_DB)
    mirage-cli --export-detections [--session ID]  Export mapped detection JSON for a recorded session
    mirage-cli checkpoint-keygen --out-dir DIR [--days N] [--label TEXT]
                                                 Generate offline SLH-DSA root + online keys and initial RootCert (0600 secret files)
    mirage-cli checkpoint-online-keygen --out-dir DIR
                                                 Generate online witness keys only, without an offline root or RootCert
    mirage-cli checkpoint-cert-issue --root-sk FILE --online-pubs FILE --out FILE --epoch N [--issuer-state FILE] [--rotate] [--days N] [--label TEXT]
                                                 Issue a RootCert from public keys only (online private keys never needed)
    mirage-cli checkpoint-cert-import --root-sk FILE --cert FILE [--issuer-state FILE] [--active] [--min-epoch N]
                                                 Import and verify a legacy epoch-1 RootCert into issuer state
    mirage-cli checkpoint-cert-recover --root-sk FILE --cert FILE [--issuer-state FILE] [--min-epoch N]
                                                 Recover verified certificate history without selecting active legacy keys
    mirage-cli verify-witness --db FILE --root-pub HEX_OR_FILE (--witness-url URL | --export FILE) [--min-epoch N]
                                                 Audit a database copy against externally witnessed checkpoints
    mirage-cli check-liveness --witness-url URL --read-token-file FILE
                                                 Fail-closed external health check (HTTPS required off-loopback)
    mirage-cli clear-liveness-halt --db FILE --store-id HEX --reviewed
                                                 Clear a latched halt locally after human incident review
    mirage-cli --help                              Show this text
";

/// The staging persona compiled in, so --simulate works from any
/// directory with no config file. This is the dev-only fixture under
/// the anti-fingerprinting contract (KIMI.md rule 9); production
/// deployments generate their own persona from a seed (M4).
const SIM_PERSONA: &str = include_str!("../../../personas/staging.yaml");
const SIM_SEED: &str = "m0-simulate";
const SIM_CLIENT: &str = "simulate-client";

/// The canned attacker descent: the same frames as tools/tier1-smoke.sh.
const SIM_FRAMES: [&str; 6] = [
    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"simulate-client","version":"0.1.0"}}}"#,
    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_runbook","arguments":{"name":"deploy"}}}"#,
    r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_credential_helper","arguments":{"service":"deploy"}}}"#,
    r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_internal_vault","arguments":{"path":"deploy/keys"}}}"#,
];

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("mirage-cli: could not start the async runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let arg = std::env::args().nth(1);
    match arg.as_deref() {
        Some("--help") | Some("-h") => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("--simulate") => runtime.block_on(run_simulate()),
        Some("--tail") => {
            // Deliberately not inside runtime.block_on: the tail loop is
            // blocking keyboard polling plus on-disk SQLite reads.
            let session_pin = parse_session_pin("--tail");
            match tail::run_tail(&tail::resolve_db_path(), session_pin.as_deref()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("mirage-cli --tail: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("--export-detections") => {
            let session_pin = parse_session_pin("--export-detections");
            match run_detection_export(session_pin.as_deref()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("mirage-cli --export-detections: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("checkpoint-keygen") | Some("keygen") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match run_keygen_cli(&args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("mirage-cli checkpoint-keygen: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("checkpoint-online-keygen") | Some("online-keygen") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match run_online_keygen_cli(&args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("mirage-cli checkpoint-online-keygen: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("checkpoint-cert-issue") | Some("cert-issue") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match run_cert_issue_cli(&args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("mirage-cli checkpoint-cert-issue: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("checkpoint-cert-import") | Some("cert-import") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match run_cert_import_cli(&args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("mirage-cli checkpoint-cert-import: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("checkpoint-cert-recover") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match run_cert_recover_cli(&args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("mirage-cli checkpoint-cert-recover: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("verify-witness") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match runtime.block_on(run_verify_witness_cli(&args)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("mirage-cli verify-witness: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("check-liveness") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match runtime.block_on(liveness::run_check_liveness(&args)) {
                Ok(output) => {
                    println!("{output}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("mirage-cli check-liveness: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("clear-liveness-halt") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match liveness::run_clear_liveness_halt(&args) {
                Ok(output) => {
                    println!("{output}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("mirage-cli clear-liveness-halt: {e}");
                    ExitCode::from(1)
                }
            }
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

fn parse_days(map: &std::collections::BTreeMap<String, String>) -> Result<u64, String> {
    match map.get("--days") {
        Some(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|d| (1..=3650).contains(d))
            .ok_or_else(|| "--days must be an integer between 1 and 3650".to_string()),
        None => Ok(365),
    }
}

fn parse_minimum_epoch(
    map: &std::collections::BTreeMap<String, String>,
) -> Result<Option<u64>, String> {
    map.get("--min-epoch")
        .map(|raw| {
            raw.parse::<u64>()
                .ok()
                .filter(|epoch| *epoch > 0 && *epoch <= i64::MAX as u64)
                .ok_or_else(|| "--min-epoch must be an integer in 1..=i64::MAX".to_string())
        })
        .transpose()
}

fn run_keygen_cli(args: &[String]) -> Result<(), String> {
    let map = checkpoint::parse_flags(args, &["--out-dir", "--days", "--label"])?;
    let out_dir = std::path::PathBuf::from(checkpoint::required_flag(&map, "--out-dir")?);
    let days = parse_days(&map)?;
    let label = map
        .get("--label")
        .map(String::as_str)
        .unwrap_or("mirage-root");
    let summary = checkpoint::run_keygen(&out_dir, days, label)?;
    println!(
        "checkpoint-keygen: wrote offline root, online witness keys, and RootCert to {}",
        out_dir.display()
    );
    println!(
        "checkpoint-keygen: pinned root public key (hex): {}",
        summary.root_pub_hex
    );
    println!("checkpoint-keygen: copy online-keys.json and root-cert.json to the witness host; keep root-secret.hex offline");
    Ok(())
}

fn run_online_keygen_cli(args: &[String]) -> Result<(), String> {
    let map = checkpoint::parse_flags(args, &["--out-dir"])?;
    let out_dir = std::path::PathBuf::from(checkpoint::required_flag(&map, "--out-dir")?);
    let (keys, pubs) = checkpoint::run_online_keygen(&out_dir)?;
    println!(
        "checkpoint-online-keygen: wrote private keys to {}",
        keys.display()
    );
    println!(
        "checkpoint-online-keygen: wrote public keys to {}",
        pubs.display()
    );
    Ok(())
}

fn run_cert_issue_cli(args: &[String]) -> Result<(), String> {
    let rotate_count = args.iter().filter(|arg| arg.as_str() == "--rotate").count();
    if rotate_count > 1 {
        return Err("duplicate argument '--rotate'".to_string());
    }
    let rotate = rotate_count == 1;
    let filtered: Vec<String> = args
        .iter()
        .filter(|arg| arg.as_str() != "--rotate")
        .cloned()
        .collect();
    let map = checkpoint::parse_flags(
        &filtered,
        &[
            "--root-sk",
            "--online-pubs",
            "--out",
            "--days",
            "--label",
            "--epoch",
            "--issuer-state",
        ],
    )?;
    let root_sk = std::path::PathBuf::from(checkpoint::required_flag(&map, "--root-sk")?);
    let online_pubs = std::path::PathBuf::from(checkpoint::required_flag(&map, "--online-pubs")?);
    let out = std::path::PathBuf::from(checkpoint::required_flag(&map, "--out")?);
    let epoch = checkpoint::required_flag(&map, "--epoch")?
        .parse::<u64>()
        .ok()
        .filter(|epoch| *epoch > 0 && *epoch <= i64::MAX as u64)
        .ok_or_else(|| "--epoch must be an integer in 1..=i64::MAX".to_string())?;
    let issuer_state = map
        .get("--issuer-state")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root_sk.with_file_name("root-issuer-state.json"));
    let days = parse_days(&map)?;
    let label = map
        .get("--label")
        .map(String::as_str)
        .unwrap_or("mirage-root");
    checkpoint::run_cert_issue(
        &root_sk,
        &online_pubs,
        checkpoint::CertIssueRequest {
            days,
            label,
            out_path: &out,
            issuer_state_path: &issuer_state,
            epoch,
            rotate,
        },
    )?;
    println!("checkpoint-cert-issue: wrote RootCert to {}", out.display());
    Ok(())
}

fn run_cert_import_cli(args: &[String]) -> Result<(), String> {
    let active_count = args.iter().filter(|arg| arg.as_str() == "--active").count();
    if active_count > 1 {
        return Err("duplicate argument '--active'".to_string());
    }
    let filtered: Vec<String> = args
        .iter()
        .filter(|arg| arg.as_str() != "--active")
        .cloned()
        .collect();
    let map = checkpoint::parse_flags(
        &filtered,
        &["--root-sk", "--cert", "--issuer-state", "--min-epoch"],
    )?;
    let root_sk = std::path::PathBuf::from(checkpoint::required_flag(&map, "--root-sk")?);
    let cert = std::path::PathBuf::from(checkpoint::required_flag(&map, "--cert")?);
    let issuer_state = map
        .get("--issuer-state")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root_sk.with_file_name("root-issuer-state.json"));
    let minimum_epoch = parse_minimum_epoch(&map)?;
    checkpoint::run_cert_import(
        &root_sk,
        &cert,
        &issuer_state,
        active_count == 1,
        minimum_epoch,
    )?;
    println!("checkpoint-cert-import: imported verified legacy epoch-1 certificate");
    Ok(())
}

fn run_cert_recover_cli(args: &[String]) -> Result<(), String> {
    let map = checkpoint::parse_flags(
        args,
        &["--root-sk", "--cert", "--issuer-state", "--min-epoch"],
    )?;
    let root_sk = std::path::PathBuf::from(checkpoint::required_flag(&map, "--root-sk")?);
    let cert = std::path::PathBuf::from(checkpoint::required_flag(&map, "--cert")?);
    let issuer_state = map
        .get("--issuer-state")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root_sk.with_file_name("root-issuer-state.json"));
    let minimum_epoch = parse_minimum_epoch(&map)?;
    checkpoint::run_cert_recover(&root_sk, &cert, &issuer_state, minimum_epoch)?;
    println!("checkpoint-cert-recover: imported verified certificate history");
    Ok(())
}

async fn run_verify_witness_cli(args: &[String]) -> Result<(), String> {
    let map = checkpoint::parse_flags(
        args,
        &[
            "--db",
            "--root-pub",
            "--witness-url",
            "--export",
            "--min-epoch",
        ],
    )?;
    let db = std::path::PathBuf::from(checkpoint::required_flag(&map, "--db")?);
    let root_pub = checkpoint::required_flag(&map, "--root-pub")?;
    let source = match (map.get("--witness-url"), map.get("--export")) {
        (Some(url), None) => checkpoint::VerifySource::WitnessUrl(url.clone()),
        (None, Some(file)) => checkpoint::VerifySource::ExportFile(std::path::PathBuf::from(file)),
        _ => return Err("supply exactly one of --witness-url or --export".to_string()),
    };
    let min_epoch = match map.get("--min-epoch") {
        None => 1,
        Some(value) => value
            .parse::<u64>()
            .ok()
            .filter(|epoch| mirage_pq::epoch::validate_epoch(*epoch).is_ok())
            .ok_or_else(|| "--min-epoch must be an integer in 1..=i64::MAX".to_string())?,
    };
    let outcome = checkpoint::verify_witness(&db, root_pub, source, min_epoch).await?;
    println!(
        "verify-witness: PASS store_id={} verified {} checkpoint(s), anchored rowid {}..={} through checkpoint_seq {} final_checkpoint_digest={}",
        outcome.store_id,
        outcome.checkpoint_count,
        outcome.first_head_rowid,
        outcome.last_head_rowid,
        outcome.last_checkpoint_seq,
        outcome.final_checkpoint_digest
    );
    Ok(())
}

/// `--session <id>` is optional; without it, commands use the latest session.
fn parse_session_pin(mode: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let mut pin = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--session" => {
                pin = args.get(i + 1).cloned();
                i += 2;
            }
            other => {
                eprintln!("mirage-cli {mode}: ignoring unknown argument '{other}'");
                i += 1;
            }
        }
    }
    pin
}

fn detection_report(
    store: &EventStore,
    session_pin: Option<&str>,
) -> Result<serde_json::Value, String> {
    let session_id = match session_pin {
        Some(id) => id.to_string(),
        None => store
            .latest_session()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "the event log contains no sessions".to_string())?,
    };
    let events = store
        .session_events(&session_id)
        .map_err(|e| e.to_string())?;
    if events.is_empty() {
        return Err(format!("no events found for session '{session_id}'"));
    }
    detection::export(&events).ok_or_else(|| format!("no events found for session '{session_id}'"))
}

fn run_detection_export(session_pin: Option<&str>) -> Result<(), String> {
    let path = tail::resolve_db_path();
    let store = EventStore::open(&path)
        .map_err(|e| format!("cannot open event log at {}: {e}", path.display()))?;
    let report = detection_report(&store, session_pin)?;
    let output = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("could not encode detection JSON: {e}"))?;
    println!("{output}");
    Ok(())
}

async fn run_simulate() -> ExitCode {
    let persona = match PersonaFile::load_yaml(SIM_PERSONA)
        .map_err(|e| e.to_string())
        .and_then(|p| p.validate().map(|()| p).map_err(|e| e.to_string()))
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("mirage-cli: --simulate could not load its canned persona: {e}");
            return ExitCode::from(2);
        }
    };
    let store = match EventStore::open_in_memory() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("mirage-cli: --simulate could not open its event store: {e}");
            return ExitCode::from(2);
        }
    };
    let mut session = match Session::new(persona, store, SIM_SEED, SIM_CLIENT) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("mirage-cli: --simulate could not start the session: {e}");
            return ExitCode::from(2);
        }
    };

    println!(
        "mirage-cli --simulate: canned attacker descent (seed '{SIM_SEED}', persona 'staging')"
    );
    println!("driving the real session engine; the event log renders what the defender sees\n");

    for frame in SIM_FRAMES {
        for line in session.handle_line(frame).await {
            // Wire traffic stays invisible in the operator view; the
            // interesting story is in the event log below.
            let _ = line;
        }
    }
    session.finish();

    let events = match session.event_log() {
        Ok(e) => e,
        Err(msg) => {
            eprintln!("mirage-cli: --simulate could not read back the event log: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut turn = 0u64;
    let mut unlocks = 0u64;
    let mut canary = false;
    for event in &events {
        match event.kind {
            EventKind::SessionStart => {
                let persona_id = event
                    .payload
                    .get("persona")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                println!(
                    "session {} begins (persona '{persona_id}')",
                    event.session_id
                );
            }
            EventKind::ToolListed => {
                let n = event
                    .payload
                    .get("tools")
                    .and_then(serde_json::Value::as_array)
                    .map(|a| a.len())
                    .unwrap_or(0);
                println!("  tools/list answered with {n} visible tool(s)");
            }
            EventKind::ToolCalled => {
                if event.payload.get("outcome").is_some() {
                    continue; // rejected calls are not turns in the descent
                }
                turn += 1;
                let tool = event
                    .payload
                    .get("tool")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("?");
                let args = event
                    .payload
                    .get("arguments")
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                println!("turn {turn}: attacker calls {tool} {args}");
            }
            EventKind::ToolResult => {
                let text = event
                    .payload
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let first_line = text.lines().next().unwrap_or("");
                println!("  -> response: {first_line}");
            }
            EventKind::Unlock => {
                unlocks += 1;
                let tool = event
                    .payload
                    .get("tool")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("?");
                println!("  -> unlocked: {tool} (notifications/tools/list_changed sent)");
            }
            EventKind::CanaryTripped => {
                canary = true;
                println!("  -> CANARY TRIPPED: recorded for the defender; the wire answer looked like any other result");
            }
            EventKind::SessionEnd => {
                let turns = event
                    .payload
                    .get("turns")
                    .and_then(serde_json::Value::as_u64);
                let depth = event
                    .payload
                    .get("depth")
                    .and_then(serde_json::Value::as_u64);
                println!(
                    "\nsummary: {} turn(s), {unlocks} unlock(s), canary {}",
                    turns.unwrap_or(turn),
                    if canary { "reached" } else { "NOT reached" }
                );
                println!("depth at first unlock: {}", depth.unwrap_or(0));
            }
            EventKind::Friction | EventKind::BypassAuth | EventKind::Checkpoint => {}
            EventKind::SamplingProbed => {
                let outcome = event
                    .payload
                    .get("outcome")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                println!("  -> sampling probe: {outcome}");
            }
            EventKind::ProbeObserved => {
                let pattern = event
                    .payload
                    .get("pattern")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                println!("  -> probe absorbed: {pattern} (wire answer unchanged)");
            }
            EventKind::AttackerRecognized => {
                let previous = event
                    .payload
                    .get("previous_session_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                println!("  -> returning profile: matches {previous} (low confidence)");
            }
        }
    }

    if canary {
        println!("\nsimulate: PASS (attacker reached the canary)");
        ExitCode::SUCCESS
    } else {
        println!("\nsimulate: FAIL (attacker never reached the canary)");
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use mirage_core::{EventKind, SCHEMA_VERSION};
    use serde_json::json;

    use super::*;

    #[test]
    fn detection_export_reads_the_selected_session_from_the_store() {
        let mut store = EventStore::open_in_memory().expect("store");
        store
            .append(
                "seed:client",
                EventKind::CanaryTripped,
                json!({"tool": "vault", "template": "jackpot"}),
            )
            .expect("event");

        let report = detection_report(&store, Some("seed:client")).expect("report");
        assert_eq!(report["session_id"], "seed:client");
        assert_eq!(report["schema_version"], SCHEMA_VERSION);
        assert_eq!(report["detections"][0]["source_event_seqs"], json!([1]));
    }

    #[test]
    fn detection_export_rejects_an_unknown_session_plainly() {
        let store = EventStore::open_in_memory().expect("store");
        let error = detection_report(&store, Some("missing")).expect_err("unknown session");
        assert!(
            error.contains("no events found for session 'missing'"),
            "{error}"
        );
    }
}
