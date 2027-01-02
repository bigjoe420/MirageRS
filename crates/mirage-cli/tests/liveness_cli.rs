use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mirage_core::liveness::{
    CommunicationState, IntegrityState, LivenessStatus, LivenessStoreStatus,
    MAX_LIVENESS_RESPONSE_BYTES, MAX_LIVENESS_STORES,
};
use mirage_witness::liveness::config::{Allowlist, StorePolicy};
use mirage_witness::liveness::store::{LivenessStore, Observation};

const ID: &str = "0123456789abcdef0123456789abcdef";
const READ_TOKEN: &str = "read-token-file-secret-0123456789abcdef";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "mirage-cli-liveness-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn store_status(id: &str) -> LivenessStoreStatus {
    LivenessStoreStatus {
        store_id: id.to_string(),
        communication: CommunicationState::Healthy,
        integrity: IntegrityState::Ok,
        retired: false,
        persistence_fault: false,
        halt_latch_pending: false,
        failing_report_pending: false,
        last_receipt_unix: Some(1_800_000_000),
        last_transition_unix: 1_800_000_000,
        episode_count: 0,
        episode_started_unix: None,
        episode_ended_unix: None,
    }
}

fn status(count: usize) -> LivenessStatus {
    LivenessStatus {
        version: 1,
        evaluator_last_run_unix: Some(1_800_000_000),
        evaluator_age_secs: Some(0),
        persistence_fault: false,
        stores: (0..count)
            .map(|index| store_status(&format!("{index:032x}")))
            .collect(),
    }
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mirage-cli"))
}

fn run_check(dir: &TempDir, url: &str) -> Output {
    let token_path = dir.path("read-token");
    std::fs::write(&token_path, format!("{READ_TOKEN}\r\n")).expect("token file");
    cli()
        .args(["check-liveness", "--witness-url", url, "--read-token-file"])
        .arg(token_path)
        .output()
        .expect("run check-liveness")
}

fn assert_failed_without_pass(output: &Output) {
    assert!(!output.status.success(), "unexpected PASS: {output:?}");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !combined.contains("PASS"),
        "failure printed PASS: {combined}"
    );
    assert!(!combined.contains(READ_TOKEN), "token leaked: {combined}");
}

fn respond_once(
    status_code: u16,
    body: Vec<u8>,
    declared_length: Option<usize>,
    delay: Duration,
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind HTTP fixture");
    let addr = listener.local_addr().expect("fixture address");
    let task = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 2048];
        let header_end = loop {
            if let Some(position) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break position + 4;
            }
            let read = stream.read(&mut buffer).expect("read request");
            if read == 0 || bytes.len() > 16 * 1024 {
                return;
            }
            bytes.extend_from_slice(&buffer[..read]);
        };
        let headers = String::from_utf8_lossy(&bytes[..header_end]);
        assert!(headers.starts_with("GET /v1/liveness HTTP/1.1\r\n"));
        assert!(headers
            .to_ascii_lowercase()
            .contains(&format!("authorization: bearer {READ_TOKEN}")));
        std::thread::sleep(delay);
        let reason = if status_code == 200 { "OK" } else { "ERROR" };
        let length = declared_length.unwrap_or(body.len());
        let _ = write!(
            stream,
            "HTTP/1.1 {status_code} {reason}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(&body);
    });
    (addr, task)
}

fn check_response(body: Vec<u8>) -> (Output, std::thread::JoinHandle<()>) {
    let dir = TempDir::new("http");
    let (addr, task) = respond_once(200, body, None, Duration::ZERO);
    let output = run_check(&dir, &format!("http://{addr}"));
    (output, task)
}

#[test]
fn check_liveness_accepts_healthy_status_and_never_prints_read_token() {
    let (output, task) = check_response(serde_json::to_vec(&status(1)).expect("status JSON"));
    task.join().expect("HTTP fixture");
    assert!(output.status.success(), "failed: {output:?}");
    let stdout = String::from_utf8(output.stdout).expect("stdout UTF-8");
    assert!(stdout.contains("PASS"));
    assert!(stdout.contains("retired=false"));
    assert!(!stdout.contains(READ_TOKEN));
}

#[test]
fn check_liveness_fails_closed_for_http_and_body_failures() {
    for status_code in [401, 403, 500, 302] {
        let dir = TempDir::new("http-status");
        let (addr, task) = respond_once(status_code, Vec::new(), None, Duration::ZERO);
        let output = run_check(&dir, &format!("http://{addr}/v1/liveness"));
        task.join().expect("HTTP fixture");
        assert_failed_without_pass(&output);
    }
    for body in [
        b"not-json".to_vec(),
        br#"{"version":1,"evaluator_age_secs":0,"persistence_fault":false,"stores":[],"unknown":true}"#.to_vec(),
        serde_json::to_vec(&LivenessStatus {
            version: 2,
            ..status(1)
        })
        .expect("wrong version"),
        serde_json::to_vec(&LivenessStatus {
            evaluator_age_secs: None,
            ..status(1)
        })
        .expect("missing age"),
        vec![b' '; MAX_LIVENESS_RESPONSE_BYTES + 1],
    ] {
        let (output, task) = check_response(body);
        task.join().expect("HTTP fixture");
        assert_failed_without_pass(&output);
    }
}

#[test]
fn check_liveness_rejects_invalid_duplicate_and_excess_store_ids() {
    let mut duplicate = status(1);
    duplicate.stores.push(duplicate.stores[0].clone());
    let mut invalid = status(1);
    invalid.stores[0].store_id = "not-an-id".to_string();
    for value in [duplicate, invalid, status(MAX_LIVENESS_STORES + 1)] {
        let (output, task) = check_response(serde_json::to_vec(&value).expect("status JSON"));
        task.join().expect("HTTP fixture");
        assert_failed_without_pass(&output);
    }
    let (output, task) = check_response(
        serde_json::to_vec(&status(MAX_LIVENESS_STORES)).expect("64-store status JSON"),
    );
    task.join().expect("HTTP fixture");
    assert!(
        output.status.success(),
        "64 valid stores failed: {output:?}"
    );

    let mut exact_cap = serde_json::to_vec(&status(1)).expect("status JSON");
    exact_cap.resize(MAX_LIVENESS_RESPONSE_BYTES, b' ');
    let (output, task) = check_response(exact_cap);
    task.join().expect("HTTP fixture");
    assert!(
        output.status.success(),
        "exact 64 KiB response failed: {output:?}"
    );
}

#[test]
fn check_liveness_rejects_unreachable_timeout_and_incomplete_responses() {
    // This loopback refusal simulates an external poller losing its endpoint. It does not prove
    // physical witness-host-death detection; that still requires the human two-host check.
    let dir = TempDir::new("unreachable");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("closed port");
    let addr = listener.local_addr().expect("address");
    drop(listener);
    assert_failed_without_pass(&run_check(&dir, &format!("http://{addr}")));

    let dir = TempDir::new("timeout");
    let (addr, task) = respond_once(
        200,
        serde_json::to_vec(&status(1)).expect("JSON"),
        None,
        Duration::from_secs(7),
    );
    assert_failed_without_pass(&run_check(&dir, &format!("http://{addr}")));
    task.join().expect("timeout fixture");

    let dir = TempDir::new("incomplete");
    let (addr, task) = respond_once(200, b"{".to_vec(), Some(100), Duration::ZERO);
    assert_failed_without_pass(&run_check(&dir, &format!("http://{addr}")));
    task.join().expect("incomplete fixture");
}

#[test]
fn both_commands_reject_missing_extra_and_duplicate_flags() {
    let dir = TempDir::new("flags");
    let token = dir.path("token");
    std::fs::write(&token, READ_TOKEN).expect("token");
    let cases = [
        vec!["check-liveness".to_string()],
        vec![
            "check-liveness".to_string(),
            "--witness-url".to_string(),
            "http://127.0.0.1:9788".to_string(),
            "--witness-url".to_string(),
            "http://127.0.0.1:9788".to_string(),
            "--read-token-file".to_string(),
            token.to_string_lossy().into_owned(),
        ],
        vec![
            "check-liveness".to_string(),
            "--witness-url".to_string(),
            "http://127.0.0.1:9788".to_string(),
            "--read-token-file".to_string(),
            token.to_string_lossy().into_owned(),
            "--extra".to_string(),
            "x".to_string(),
        ],
        vec!["clear-liveness-halt".to_string()],
        vec![
            "clear-liveness-halt".to_string(),
            "--db".to_string(),
            dir.path("db").to_string_lossy().into_owned(),
            "--store-id".to_string(),
            ID.to_string(),
            "--reviewed".to_string(),
            "--reviewed".to_string(),
        ],
    ];
    for args in cases {
        let output = cli().args(args).output().expect("CLI process");
        assert_failed_without_pass(&output);
    }
}

fn allowlist() -> Allowlist {
    Allowlist {
        stores: BTreeMap::from([(
            ID.to_string(),
            StorePolicy {
                store_id: ID.to_string(),
                heartbeat_digest: [7; 32],
                expected_send_interval_secs: 30,
                late_after_secs: 90,
                retired: false,
            },
        )]),
    }
}

fn liveness_db(path: &Path, halted: bool) {
    let store = LivenessStore::open(
        path,
        &allowlist(),
        Observation {
            wall_unix: 1_800_000_000,
            monotonic: Duration::ZERO,
        },
    )
    .expect("liveness fixture");
    if halted {
        let conn = rusqlite::Connection::open(path).expect("fixture connection");
        conn.execute(
            "UPDATE liveness_current SET halt_latched = 1, integrity = 'halted_latched' WHERE store_id = ?1",
            [ID],
        )
        .expect("latch fixture");
    }
    drop(store);
}

fn clear_args(path: &Path, id: &str) -> Vec<String> {
    vec![
        "clear-liveness-halt".to_string(),
        "--db".to_string(),
        path.to_string_lossy().into_owned(),
        "--store-id".to_string(),
        id.to_string(),
        "--reviewed".to_string(),
    ]
}

#[test]
fn reviewed_clear_records_one_transition_and_preserves_communication() {
    let dir = TempDir::new("clear");
    let path = dir.path("liveness.db");
    liveness_db(&path, true);
    let output = cli().args(clear_args(&path, ID)).output().expect("clear");
    assert!(output.status.success(), "clear failed: {output:?}");
    let conn = rusqlite::Connection::open(&path).expect("verify database");
    let (communication, integrity, latch): (String, String, i64) = conn
        .query_row(
            "SELECT communication, integrity, halt_latched FROM liveness_current WHERE store_id = ?1",
            [ID],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("current row");
    assert_eq!(communication, "awaiting_first");
    assert_eq!(integrity, "ok");
    assert_eq!(latch, 0);
    let transitions: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM liveness_transitions WHERE store_id = ?1 AND reason = 'reviewed_local_halt_clear'",
            [ID],
            |row| row.get(0),
        )
        .expect("transition count");
    assert_eq!(transitions, 1);
}

#[test]
fn clear_rejects_unknown_unlatched_malformed_and_wrong_schema_without_transitions() {
    let dir = TempDir::new("clear-rejections");
    let unknown = dir.path("unknown.db");
    liveness_db(&unknown, true);
    let output = cli()
        .args(clear_args(&unknown, "11111111111111111111111111111111"))
        .output()
        .expect("unknown store");
    assert_failed_without_pass(&output);

    let unlatched = dir.path("unlatched.db");
    liveness_db(&unlatched, false);
    assert_failed_without_pass(
        &cli()
            .args(clear_args(&unlatched, ID))
            .output()
            .expect("unlatched store"),
    );

    let malformed = dir.path("malformed.db");
    liveness_db(&malformed, true);
    let mut args = clear_args(&malformed, "BAD");
    args.pop();
    args.push("--reviewed".to_string());
    assert_failed_without_pass(&cli().args(args).output().expect("malformed ID"));

    let missing = dir.path("missing.db");
    assert_failed_without_pass(
        &cli()
            .args(clear_args(&missing, ID))
            .output()
            .expect("missing database"),
    );
    assert!(!missing.exists(), "local clear created a missing database");

    let ledger = dir.path("ledger.db");
    rusqlite::Connection::open(&ledger)
        .expect("ledger")
        .execute_batch("CREATE TABLE witnessed_checkpoints (store_id TEXT);")
        .expect("ledger schema");
    assert_failed_without_pass(
        &cli()
            .args(clear_args(&ledger, ID))
            .output()
            .expect("wrong schema"),
    );
    for path in [&unknown, &unlatched, &malformed, &ledger] {
        let conn = rusqlite::Connection::open(path).expect("rejection database");
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'liveness_transitions'",
                [],
                |row| row.get(0),
            )
            .expect("schema query");
        if count == 1 {
            let transitions: i64 = conn
                .query_row("SELECT COUNT(*) FROM liveness_transitions", [], |row| {
                    row.get(0)
                })
                .expect("transition count");
            assert_eq!(transitions, 0, "rejected clear wrote a transition");
        }
    }
}
