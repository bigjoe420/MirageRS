use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use mirage_core::persona::PersonaFile;
use mirage_core::store::EventStore;
use mirage_core::EventKind;
use mirage_pq::{OnlineSigningKeys, SignedCheckpoint, SignedRootCert};
use mirage_server::checkpoint::{
    run_checkpoint_scheduler, CheckpointConfig, CheckpointStep, CheckpointWorker,
};
use mirage_server::session::Session;
use mirage_witness::server::serve_listener;
use mirage_witness::WitnessState;
use serde_json::json;

const PUSH_TOKEN: &str = "scheduler-e2e-token-0123456789abcdef";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(1);
        let id = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mirage-scheduler-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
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

fn fixture() -> &'static (String, [u8; 32], [u8; 32], SignedRootCert) {
    static CELL: OnceLock<(String, [u8; 32], [u8; 32], SignedRootCert)> = OnceLock::new();
    CELL.get_or_init(|| {
        let root = mirage_pq::OfflineRootKeypair::generate().expect("root keygen");
        let online = OnlineSigningKeys::generate().expect("online keygen");
        let (ed, ml) = online.export_seeds();
        let cert = root
            .issue_root_cert(
                &online.verifying_keys(),
                1,
                1_700_000_000,
                1_950_000_000,
                "scheduler-test-root",
            )
            .expect("issue cert");
        (root.verifying_key_hex(), ed, ml, cert)
    })
}

async fn start_witness(db_path: &Path) -> (String, Arc<WitnessState>, tokio::task::JoinHandle<()>) {
    let (root_hex, ed, ml, cert) = fixture();
    let keys = OnlineSigningKeys::from_seeds(ed, ml).expect("keys from seeds");
    let state = Arc::new(
        WitnessState::open(db_path, keys, cert.clone(), PUSH_TOKEN, root_hex, 1)
            .expect("open witness state"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind witness");
    let addr = listener.local_addr().expect("listener addr");
    let handle = tokio::spawn(serve_listener(listener, Arc::clone(&state)));
    (format!("http://{addr}"), state, handle)
}

fn worker_config(base_url: &str) -> CheckpointConfig {
    CheckpointConfig::parse_config(
        Some("5"),
        Some(&format!("{base_url}/v1/checkpoints")),
        None,
        Some(PUSH_TOKEN),
        Some(&fixture().0),
        None,
    )
    .expect("valid config")
    .expect("enabled")
}

fn append_rows(store: &mut EventStore, session: &str, count: usize) {
    for i in 0..count {
        store
            .append(
                session,
                EventKind::ToolCalled,
                json!({"tool": "read_runbook", "seq_marker": i}),
            )
            .expect("append event");
    }
}

#[tokio::test]
async fn worker_pushes_restart_reconciles_and_local_rollback_halts() {
    let dir = TempDir::new("chain");
    let witness_db = dir.path("witness.db");
    let (base_url, _state, witness_task) = start_witness(&witness_db).await;
    let db_path = dir.path("decoy.db");
    let backup_path = dir.path("decoy-backup.db");

    let mut store = EventStore::open(&db_path).expect("open decoy store");
    append_rows(&mut store, "s:one", 12);
    let cfg = worker_config(&base_url);
    let mut worker = CheckpointWorker::new(cfg.clone()).expect("worker");

    let first = worker
        .step(store.checkpoint_snapshot().expect("snap"), &db_path)
        .await;
    assert!(
        matches!(
            first,
            CheckpointStep::Witnessed {
                checkpoint_seq: 1,
                head_rowid: 12
            }
        ),
        "got {first:?}"
    );
    // Backup taken after checkpoint 1 (rowid 12) for rollback simulation.
    std::fs::copy(&db_path, &backup_path).expect("copy backup");

    append_rows(&mut store, "s:one", 8);
    let second = worker
        .step(store.checkpoint_snapshot().expect("snap"), &db_path)
        .await;
    assert!(
        matches!(
            second,
            CheckpointStep::Witnessed {
                checkpoint_seq: 2,
                head_rowid: 20
            }
        ),
        "got {second:?}"
    );
    let unchanged = worker
        .step(store.checkpoint_snapshot().expect("snap"), &db_path)
        .await;
    assert_eq!(unchanged, CheckpointStep::Unchanged { head_rowid: 20 });

    // Simulated process restart: fresh worker must resume from witness head
    // (not re-submit seq 1) and extend the chain once new rows arrive.
    drop(store);
    let store = EventStore::open(&db_path).expect("reopen decoy store");
    let mut restarted = CheckpointWorker::new(cfg.clone()).expect("restarted worker");
    let after_restart = restarted
        .step(store.checkpoint_snapshot().expect("snap"), &db_path)
        .await;
    assert_eq!(after_restart, CheckpointStep::Unchanged { head_rowid: 20 });
    let mut store = store;
    append_rows(&mut store, "s:one", 5);
    let third = restarted
        .step(store.checkpoint_snapshot().expect("snap"), &db_path)
        .await;
    assert!(
        matches!(
            third,
            CheckpointStep::Witnessed {
                checkpoint_seq: 3,
                head_rowid: 25
            }
        ),
        "got {third:?}"
    );
    drop(store);

    // Roll back the live database file to the older backup (rowid 12 < 25).
    std::fs::copy(&backup_path, &db_path).expect("restore older backup");
    let rolled_store = EventStore::open(&db_path).expect("open rolled back db");
    let halted = restarted
        .step(rolled_store.checkpoint_snapshot().expect("snap"), &db_path)
        .await;
    match halted {
        CheckpointStep::Halted { reason } => {
            assert!(reason.contains("rollback"), "reason: {reason}");
        }
        other => panic!("expected rollback halt, got {other:?}"),
    }
    let still_halted = restarted
        .step(rolled_store.checkpoint_snapshot().expect("snap"), &db_path)
        .await;
    assert!(matches!(still_halted, CheckpointStep::Halted { .. }));

    // Witness ledger retained its 3 original checkpoints (never poisoned).
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let list: Vec<SignedCheckpoint> = client
        .get(format!("{base_url}/v1/checkpoints"))
        .send()
        .await
        .expect("get list")
        .json()
        .await
        .expect("decode list");
    assert_eq!(list.len(), 3);
    for env in &list {
        env.verify(&fixture().0).expect("witness envelope verifies");
    }
    witness_task.abort();
}

fn overwrite_first_row_preserving_cached_head(db_path: &Path) {
    let conn = rusqlite::Connection::open(db_path).expect("open tampering connection");
    let changed = conn
        .execute(
            "UPDATE events SET canonical = ?1 WHERE rowid = (SELECT MIN(rowid) FROM events)",
            [b"{\"tampered\":true}".as_slice()],
        )
        .expect("rewrite witnessed canonical row");
    assert_eq!(changed, 1);
}

#[tokio::test]
async fn worker_halts_on_equal_rowid_witnessed_prefix_divergence() {
    let dir = TempDir::new("equal-prefix-fork");
    let (base_url, _state, witness_task) = start_witness(&dir.path("witness.db")).await;
    let db_path = dir.path("decoy.db");
    let mut store = EventStore::open(&db_path).expect("open decoy store");
    append_rows(&mut store, "s:fork", 4);
    let mut worker = CheckpointWorker::new(worker_config(&base_url)).expect("worker");
    assert!(matches!(
        worker
            .step(store.checkpoint_snapshot().expect("snap"), &db_path)
            .await,
        CheckpointStep::Witnessed {
            checkpoint_seq: 1,
            head_rowid: 4
        }
    ));
    drop(store);

    overwrite_first_row_preserving_cached_head(&db_path);
    let store = EventStore::open(&db_path).expect("reopen diverged store");
    let outcome = worker
        .step(store.checkpoint_snapshot().expect("snap"), &db_path)
        .await;
    assert!(
        matches!(outcome, CheckpointStep::Halted { ref reason } if reason.contains("divergence")),
        "expected divergence halt, got {outcome:?}"
    );
    witness_task.abort();
}

#[tokio::test]
async fn worker_halts_before_extending_a_diverged_witnessed_prefix() {
    let dir = TempDir::new("extended-prefix-fork");
    let (base_url, _state, witness_task) = start_witness(&dir.path("witness.db")).await;
    let db_path = dir.path("decoy.db");
    let mut store = EventStore::open(&db_path).expect("open decoy store");
    append_rows(&mut store, "s:fork", 4);
    let mut worker = CheckpointWorker::new(worker_config(&base_url)).expect("worker");
    assert!(matches!(
        worker
            .step(store.checkpoint_snapshot().expect("snap"), &db_path)
            .await,
        CheckpointStep::Witnessed {
            checkpoint_seq: 1,
            head_rowid: 4
        }
    ));
    drop(store);

    overwrite_first_row_preserving_cached_head(&db_path);
    let mut store = EventStore::open(&db_path).expect("reopen diverged store");
    append_rows(&mut store, "s:fork", 1);
    let outcome = worker
        .step(store.checkpoint_snapshot().expect("snap"), &db_path)
        .await;
    assert!(
        matches!(outcome, CheckpointStep::Halted { ref reason } if reason.contains("divergence")),
        "expected divergence halt, got {outcome:?}"
    );
    witness_task.abort();
}

#[tokio::test]
async fn witness_down_never_blocks_or_changes_mcp_requests_or_leaks_secrets() {
    let dir = TempDir::new("witness-down");
    // Reserve and immediately release a loopback port so nothing listens on it.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let dead_addr = closed.local_addr().expect("local addr");
    drop(closed);
    let dead_url = format!("http://{dead_addr}/v1/checkpoints");
    let cfg = CheckpointConfig::parse_config(
        Some("5"),
        Some(&dead_url),
        None,
        Some(PUSH_TOKEN),
        Some(&fixture().0),
        None,
    )
    .expect("valid")
    .expect("enabled");

    let persona = PersonaFile::load_yaml(include_str!("../../../personas/staging.yaml"))
        .expect("load persona");
    let with_db = dir.path("with-scheduler.db");
    let control_db = dir.path("control.db");
    let sched_store = EventStore::open(&with_db).expect("sched store");
    let control_store = EventStore::open(&control_db).expect("control store");
    let mut sched_session =
        Session::new(persona.clone(), sched_store, "fixed-seed", "client-a").expect("session A");
    let mut control_session =
        Session::new(persona, control_store, "fixed-seed", "client-a").expect("session B");

    let bg = tokio::spawn(run_checkpoint_scheduler(
        cfg,
        with_db.clone(),
        mirage_core::store::StoreLimits::default(),
    ));

    let frames = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"client-a","version":"0.1"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_runbook","arguments":{"name":"deploy"}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_credential_helper","arguments":{"service":"deploy"}}}"#,
    ];
    for frame in frames {
        let start = Instant::now();
        let got = sched_session.handle_line(frame).await;
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "MCP request delayed by witness"
        );
        let expected = control_session.handle_line(frame).await;
        let got_json: Vec<serde_json::Value> = got
            .iter()
            .map(|s| serde_json::from_str(s).expect("json"))
            .collect();
        let exp_json: Vec<serde_json::Value> = expected
            .iter()
            .map(|s| serde_json::from_str(s).expect("json"))
            .collect();
        assert_eq!(
            got_json, exp_json,
            "wire behavior changed while witness is down"
        );
    }
    sched_session.finish();
    control_session.finish();
    bg.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // No false witnessed Checkpoint events and no token persisted in SQLite.
    let raw = std::fs::read(&with_db).expect("read db bytes");
    assert!(raw
        .windows(PUSH_TOKEN.len())
        .all(|w| w != PUSH_TOKEN.as_bytes()));
    let verify_store = EventStore::open(&with_db).expect("reopen verify store");
    let events = verify_store.session_events("fixed-seed:client-a");
    if let Ok(events) = events {
        assert!(!events.iter().any(|e| {
            e.kind == EventKind::Checkpoint
                && e.payload
                    .get("witnessed")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
        }));
    }
}

#[tokio::test]
async fn oversized_witness_response_is_never_marked_witnessed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake witness");
    let addr = listener.local_addr().expect("addr");
    let fake_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = stream.read(&mut buf).await;
                let path_is_head = String::from_utf8_lossy(&buf).starts_with("GET /v1/head");
                let response = if path_is_head {
                    let body = "{\"error\":\"no_checkpoints\"}";
                    format!("HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n".to_string()
                };
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    let dir = TempDir::new("oversize");
    let db_path = dir.path("decoy.db");
    let mut store = EventStore::open(&db_path).expect("open store");
    append_rows(&mut store, "s:cap", 3);
    let cfg = CheckpointConfig::parse_config(
        Some("5"),
        Some(&format!("http://{addr}/v1/checkpoints")),
        None,
        Some(PUSH_TOKEN),
        Some(&fixture().0),
        None,
    )
    .expect("cfg")
    .expect("enabled");
    let mut worker = CheckpointWorker::new(cfg).expect("worker");
    let outcome = worker
        .step(store.checkpoint_snapshot().expect("snap"), &db_path)
        .await;
    assert!(
        matches!(outcome, CheckpointStep::Unwitnessed { .. }),
        "got {outcome:?}"
    );
    fake_task.abort();
}

#[tokio::test]
async fn worker_halts_on_head_below_minimum_epoch() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake witness");
    let addr = listener.local_addr().expect("addr");
    let dir = TempDir::new("epoch-floor");
    let db_path = dir.path("decoy.db");
    let store = EventStore::open(&db_path).expect("open store");
    let snapshot = store.checkpoint_snapshot().expect("snapshot");
    let head = mirage_core::checkpoint::CheckpointHead {
        checkpoint_version: 1,
        alg_suite: "ed25519+ml-dsa-65/v1".to_string(),
        store_id: snapshot.store_id.clone(),
        checkpoint_seq: 1,
        head_rowid: snapshot.head_rowid,
        chain_head: snapshot.chain_head.clone(),
        prev_checkpoint_digest: mirage_core::checkpoint::genesis_checkpoint_digest(
            &snapshot.store_id,
        ),
        interval_secs: 5,
        created_at_unix: 1_800_000_000,
    };
    let (root_hex, ed, ml, cert) = fixture();
    let keys = OnlineSigningKeys::from_seeds(ed, ml).expect("keys");
    let body = serde_json::to_string(
        &keys
            .sign_checkpoint(head, cert.clone())
            .expect("signed head"),
    )
    .expect("body");
    let task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut request = vec![0u8; 4096];
            let _ = stream.read(&mut request).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    let cfg = CheckpointConfig::parse_config(
        Some("5"),
        Some(&format!("http://{addr}/v1/checkpoints")),
        None,
        Some(PUSH_TOKEN),
        Some(root_hex),
        Some("2"),
    )
    .expect("config")
    .expect("enabled");
    let mut worker = CheckpointWorker::new(cfg).expect("worker");
    let outcome = worker.step(snapshot, &db_path).await;
    assert!(
        matches!(outcome, CheckpointStep::Halted { .. }),
        "{outcome:?}"
    );
    task.await.expect("fake witness");
}

#[tokio::test]
async fn worker_halts_on_stale_signer_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake witness");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut request = vec![0u8; 8192];
                let n = stream.read(&mut request).await.expect("read");
                let is_head = String::from_utf8_lossy(&request[..n]).starts_with("GET /v1/head");
                let (status, body) = if is_head {
                    ("404 Not Found", "{\"error\":\"no_checkpoints\"}")
                } else {
                    ("503 Service Unavailable", "{\"error\":\"stale_signer\"}")
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        }
    });
    let dir = TempDir::new("stale-signer");
    let db_path = dir.path("decoy.db");
    let mut store = EventStore::open(&db_path).expect("open store");
    append_rows(&mut store, "s:stale", 1);
    let cfg = CheckpointConfig::parse_config(
        Some("5"),
        Some(&format!("http://{addr}/v1/checkpoints")),
        None,
        Some(PUSH_TOKEN),
        Some(&fixture().0),
        None,
    )
    .expect("config")
    .expect("enabled");
    let mut worker = CheckpointWorker::new(cfg).expect("worker");
    let outcome = worker
        .step(store.checkpoint_snapshot().expect("snapshot"), &db_path)
        .await;
    assert!(
        matches!(outcome, CheckpointStep::Halted { .. }),
        "{outcome:?}"
    );
    task.await.expect("fake witness");
}
