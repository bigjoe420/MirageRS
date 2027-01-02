use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use mirage_core::liveness::CheckpointLivenessStatus;
use mirage_core::persona::PersonaFile;
use mirage_core::store::EventStore;
use mirage_core::EventKind;
use mirage_pq::{OnlineSigningKeys, SignedCheckpoint, SignedRootCert};
use mirage_server::checkpoint::{
    run_checkpoint_scheduler, run_checkpoint_scheduler_observed, CheckpointConfig, CheckpointStep,
    CheckpointWorker,
};
use mirage_server::liveness::CheckpointHealth;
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

async fn start_witness(
    db_path: &Path,
) -> (
    String,
    Arc<WitnessState>,
    tokio::task::JoinHandle<Result<(), String>>,
) {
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
async fn checkpoint_health_observes_scheduler_success_and_exit() {
    let dir = TempDir::new("observed-health");
    let (base_url, _state, witness_task) = start_witness(&dir.path("witness.db")).await;
    let db_path = dir.path("decoy.db");
    let mut store = EventStore::open(&db_path).expect("open decoy store");
    append_rows(&mut store, "observed-health", 1);
    let health = Arc::new(CheckpointHealth::new(5));
    let scheduler = tokio::spawn(run_checkpoint_scheduler_observed(
        worker_config(&base_url),
        db_path,
        mirage_core::store::StoreLimits::default(),
        Arc::clone(&health),
    ));

    tokio::time::timeout(Duration::from_secs(2), async {
        while health.status() != CheckpointLivenessStatus::Ok {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("first successful cycle reports ok");
    scheduler.abort();
    scheduler.await.expect_err("scheduler was aborted");
    assert_eq!(health.status(), CheckpointLivenessStatus::Failing);
    witness_task.abort();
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

mod policy_regression {
    use super::*;
    use mirage_core::checkpoint::{
        checkpoint_digest_hex, genesis_checkpoint_digest, CheckpointHead,
        ALG_SUITE_ED25519_ML_DSA_65, CHECKPOINT_VERSION,
    };
    use mirage_core::store::CheckpointSnapshot;
    use mirage_pq::OfflineRootKeypair;
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct PolicyFixture {
        root: OfflineRootKeypair,
        first_seeds: ([u8; 32], [u8; 32]),
        second_seeds: ([u8; 32], [u8; 32]),
        first_epoch1: SignedRootCert,
        first_epoch1_renewal: SignedRootCert,
        second_epoch1: SignedRootCert,
        second_epoch2: SignedRootCert,
        reused_ed_epoch2: SignedRootCert,
        reused_ml_epoch2: SignedRootCert,
    }

    impl PolicyFixture {
        fn new() -> Self {
            let root = OfflineRootKeypair::generate().expect("policy root");
            let first = OnlineSigningKeys::generate().expect("first policy keys");
            let second = OnlineSigningKeys::generate().expect("second policy keys");
            let first_seeds = first.export_seeds();
            let second_seeds = second.export_seeds();
            let reused_ed = OnlineSigningKeys::from_seeds(&first_seeds.0, &second_seeds.1)
                .expect("reused Ed25519 component");
            let reused_ml = OnlineSigningKeys::from_seeds(&second_seeds.0, &first_seeds.1)
                .expect("reused ML-DSA component");
            let issue = |online: &OnlineSigningKeys, epoch: u64, label: &str| {
                root.issue_root_cert(
                    &online.verifying_keys(),
                    epoch,
                    1_700_000_000,
                    1_950_000_000,
                    label,
                )
                .expect("policy certificate")
            };
            let first_epoch1 = issue(&first, 1, "policy-first-epoch1");
            let first_epoch1_renewal = issue(&first, 1, "policy-first-renewal");
            let second_epoch1 = issue(&second, 1, "policy-second-epoch1");
            let second_epoch2 = issue(&second, 2, "policy-second-epoch2");
            let reused_ed_epoch2 = issue(&reused_ed, 2, "policy-reused-ed");
            let reused_ml_epoch2 = issue(&reused_ml, 2, "policy-reused-ml");
            Self {
                root,
                first_seeds,
                second_seeds,
                first_epoch1,
                first_epoch1_renewal,
                second_epoch1,
                second_epoch2,
                reused_ed_epoch2,
                reused_ml_epoch2,
            }
        }

        fn root_hex(&self) -> String {
            self.root.verifying_key_hex()
        }

        fn first_keys(&self) -> OnlineSigningKeys {
            OnlineSigningKeys::from_seeds(&self.first_seeds.0, &self.first_seeds.1)
                .expect("first keys")
        }

        fn second_keys(&self) -> OnlineSigningKeys {
            OnlineSigningKeys::from_seeds(&self.second_seeds.0, &self.second_seeds.1)
                .expect("second keys")
        }

        fn reused_ed_keys(&self) -> OnlineSigningKeys {
            OnlineSigningKeys::from_seeds(&self.first_seeds.0, &self.second_seeds.1)
                .expect("reused Ed25519 keys")
        }

        fn reused_ml_keys(&self) -> OnlineSigningKeys {
            OnlineSigningKeys::from_seeds(&self.second_seeds.0, &self.first_seeds.1)
                .expect("reused ML-DSA keys")
        }
    }

    fn policy_fixture() -> &'static PolicyFixture {
        static CELL: OnceLock<PolicyFixture> = OnceLock::new();
        CELL.get_or_init(PolicyFixture::new)
    }

    fn signed_head(
        snapshot: &CheckpointSnapshot,
        checkpoint_seq: u64,
        previous: Option<&CheckpointHead>,
        keys: &OnlineSigningKeys,
        cert: SignedRootCert,
    ) -> SignedCheckpoint {
        let prev_checkpoint_digest = match previous {
            Some(previous) => checkpoint_digest_hex(previous).expect("previous digest"),
            None => genesis_checkpoint_digest(&snapshot.store_id),
        };
        keys.sign_checkpoint(
            CheckpointHead {
                checkpoint_version: CHECKPOINT_VERSION,
                alg_suite: ALG_SUITE_ED25519_ML_DSA_65.to_string(),
                store_id: snapshot.store_id.clone(),
                checkpoint_seq,
                head_rowid: snapshot.head_rowid,
                chain_head: snapshot.chain_head.clone(),
                prev_checkpoint_digest,
                interval_secs: 5,
                created_at_unix: 1_800_000_000,
            },
            cert,
        )
        .expect("signed remote head")
    }

    enum ScriptedResponse {
        Raw(u16, String),
        Envelope(SignedCheckpoint),
        LastHead,
        Receipt(OnlineSigningKeys, SignedRootCert),
    }

    struct ScriptedWitness {
        base_url: String,
        requests: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl ScriptedWitness {
        fn request_count(&self) -> usize {
            self.requests.load(Ordering::SeqCst)
        }
    }

    impl Drop for ScriptedWitness {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn request_is_complete(request: &[u8]) -> bool {
        let Some(header_end) = request.windows(4).position(|window| window == b"\r\n\r\n") else {
            return false;
        };
        let headers = String::from_utf8_lossy(&request[..header_end]);
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        request.len() >= header_end + 4 + content_length
    }

    fn request_body(request: &[u8]) -> &[u8] {
        let header_end = request
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("request headers");
        &request[header_end + 4..]
    }

    async fn start_scripted_witness(responses: Vec<ScriptedResponse>) -> ScriptedWitness {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind scripted witness");
        let addr = listener.local_addr().expect("scripted witness addr");
        let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
        let requests = Arc::new(AtomicUsize::new(0));
        let last_envelope = Arc::new(Mutex::new(None::<SignedCheckpoint>));
        let task = tokio::spawn({
            let queue = Arc::clone(&queue);
            let requests = Arc::clone(&requests);
            let last_envelope = Arc::clone(&last_envelope);
            async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let queue = Arc::clone(&queue);
                    let requests = Arc::clone(&requests);
                    let last_envelope = Arc::clone(&last_envelope);
                    tokio::spawn(async move {
                        let mut request = Vec::new();
                        let mut buffer = [0u8; 4096];
                        loop {
                            let n = stream.read(&mut buffer).await.expect("read request");
                            if n == 0 {
                                break;
                            }
                            request.extend_from_slice(&buffer[..n]);
                            if request_is_complete(&request) {
                                break;
                            }
                        }
                        requests.fetch_add(1, Ordering::SeqCst);
                        let scripted = queue.lock().expect("response queue").pop_front().unwrap_or(
                            ScriptedResponse::Raw(
                                500,
                                "{\"error\":\"unexpected_request\"}".to_string(),
                            ),
                        );
                        let (status, body) = match scripted {
                            ScriptedResponse::Raw(status, body) => (status, body),
                            ScriptedResponse::Envelope(envelope) => (
                                200,
                                serde_json::to_string(&envelope).expect("envelope JSON"),
                            ),
                            ScriptedResponse::LastHead => {
                                let envelope = last_envelope
                                    .lock()
                                    .expect("last envelope")
                                    .clone()
                                    .expect("previous receipt");
                                (
                                    200,
                                    serde_json::to_string(&envelope).expect("last head JSON"),
                                )
                            }
                            ScriptedResponse::Receipt(keys, cert) => {
                                let candidate: CheckpointHead =
                                    serde_json::from_slice(request_body(&request))
                                        .expect("checkpoint candidate");
                                let envelope =
                                    keys.sign_checkpoint(candidate, cert).expect("sign receipt");
                                let body = serde_json::to_string(&envelope).expect("receipt JSON");
                                *last_envelope.lock().expect("last envelope") = Some(envelope);
                                (200, body)
                            }
                        };
                        let reason = match status {
                            200 => "OK",
                            404 => "Not Found",
                            503 => "Service Unavailable",
                            _ => "Internal Server Error",
                        };
                        let response = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        stream
                            .write_all(response.as_bytes())
                            .await
                            .expect("write response");
                    });
                }
            }
        });
        ScriptedWitness {
            base_url: format!("http://{addr}"),
            requests,
            task,
        }
    }

    fn policy_config(base_url: &str, root_hex: &str, min_epoch: Option<&str>) -> CheckpointConfig {
        CheckpointConfig::parse_config(
            Some("5"),
            Some(&format!("{base_url}/v1/checkpoints")),
            None,
            Some(PUSH_TOKEN),
            Some(root_hex),
            min_epoch,
        )
        .expect("policy config")
        .expect("enabled")
    }

    async fn assert_remote_halt(
        db_path: &Path,
        snapshot: &CheckpointSnapshot,
        first: SignedCheckpoint,
        second: SignedCheckpoint,
        expected_reason: &str,
    ) {
        let witness = start_scripted_witness(vec![
            ScriptedResponse::Envelope(first),
            ScriptedResponse::Envelope(second),
        ])
        .await;
        let mut worker = CheckpointWorker::new(policy_config(
            &witness.base_url,
            &policy_fixture().root_hex(),
            None,
        ))
        .expect("policy worker");

        assert_eq!(
            worker.step(snapshot.clone(), db_path).await,
            CheckpointStep::Unchanged {
                head_rowid: snapshot.head_rowid
            }
        );
        assert_eq!(witness.request_count(), 1);
        let halted = worker.step(snapshot.clone(), db_path).await;
        assert!(
            matches!(halted, CheckpointStep::Halted { ref reason } if reason.contains(expected_reason)),
            "expected {expected_reason}, got {halted:?}"
        );
        assert_eq!(witness.request_count(), 2);
        assert!(matches!(
            worker.step(snapshot.clone(), db_path).await,
            CheckpointStep::Halted { .. }
        ));
        assert_eq!(witness.request_count(), 2, "halt performed network IO");
    }

    #[tokio::test]
    async fn worker_halts_on_remote_checkpoint_sequence_regression() {
        let dir = TempDir::new("sequence-fixture");
        let db_path = dir.path("decoy.db");
        let store = EventStore::open(&db_path).expect("open sequence store");
        let snapshot = store.checkpoint_snapshot().expect("sequence snapshot");
        let fixture = policy_fixture();
        let keys = fixture.first_keys();
        let high = signed_head(&snapshot, 2, None, &keys, fixture.first_epoch1.clone());
        let low = signed_head(&snapshot, 1, None, &keys, fixture.first_epoch1.clone());
        assert_remote_halt(&db_path, &snapshot, high, low, "moved backwards").await;
    }

    #[tokio::test]
    async fn worker_halts_on_remote_epoch_and_binding_regressions() {
        let dir = TempDir::new("binding-fixtures");
        let db_path = dir.path("decoy.db");
        let store = EventStore::open(&db_path).expect("open binding store");
        let snapshot = store.checkpoint_snapshot().expect("binding snapshot");
        let fixture = policy_fixture();
        let first = fixture.first_keys();
        let second = fixture.second_keys();
        let reused_ed = fixture.reused_ed_keys();
        let reused_ml = fixture.reused_ml_keys();

        let epoch2 = signed_head(&snapshot, 1, None, &second, fixture.second_epoch2.clone());
        let epoch1 = signed_head(
            &snapshot,
            2,
            Some(&epoch2.checkpoint),
            &first,
            fixture.first_epoch1.clone(),
        );
        assert_remote_halt(&db_path, &snapshot, epoch2, epoch1, "epoch_regression").await;

        let binding = signed_head(&snapshot, 1, None, &first, fixture.first_epoch1.clone());
        let conflict = signed_head(
            &snapshot,
            2,
            Some(&binding.checkpoint),
            &second,
            fixture.second_epoch1.clone(),
        );
        assert_remote_halt(
            &db_path,
            &snapshot,
            binding.clone(),
            conflict,
            "same_epoch_key_conflict",
        )
        .await;

        let reused_ed_head = signed_head(
            &snapshot,
            2,
            Some(&binding.checkpoint),
            &reused_ed,
            fixture.reused_ed_epoch2.clone(),
        );
        assert_remote_halt(
            &db_path,
            &snapshot,
            binding.clone(),
            reused_ed_head,
            "cross_epoch_key_reuse",
        )
        .await;

        let reused_ml_head = signed_head(
            &snapshot,
            2,
            Some(&binding.checkpoint),
            &reused_ml,
            fixture.reused_ml_epoch2.clone(),
        );
        assert_remote_halt(
            &db_path,
            &snapshot,
            binding,
            reused_ml_head,
            "cross_epoch_key_reuse",
        )
        .await;
    }

    #[tokio::test]
    async fn worker_accepts_valid_remote_certificate_renewal() {
        let dir = TempDir::new("remote-renewal");
        let db_path = dir.path("decoy.db");
        let store = EventStore::open(&db_path).expect("open renewal store");
        let snapshot = store.checkpoint_snapshot().expect("renewal snapshot");
        let fixture = policy_fixture();
        let keys = fixture.first_keys();
        let first = signed_head(&snapshot, 1, None, &keys, fixture.first_epoch1.clone());
        let renewal = signed_head(
            &snapshot,
            2,
            Some(&first.checkpoint),
            &keys,
            fixture.first_epoch1_renewal.clone(),
        );
        let witness = start_scripted_witness(vec![
            ScriptedResponse::Envelope(first),
            ScriptedResponse::Envelope(renewal),
        ])
        .await;
        let mut worker =
            CheckpointWorker::new(policy_config(&witness.base_url, &fixture.root_hex(), None))
                .expect("renewal worker");
        for _ in 0..2 {
            assert_eq!(
                worker.step(snapshot.clone(), &db_path).await,
                CheckpointStep::Unchanged {
                    head_rowid: snapshot.head_rowid
                }
            );
        }
        assert_eq!(witness.request_count(), 2);
    }

    #[tokio::test]
    async fn worker_halts_on_receipt_below_minimum_epoch() {
        let dir = TempDir::new("receipt-floor");
        let db_path = dir.path("decoy.db");
        let mut store = EventStore::open(&db_path).expect("open receipt store");
        append_rows(&mut store, "receipt-floor", 1);
        let snapshot = store.checkpoint_snapshot().expect("receipt snapshot");
        let fixture = policy_fixture();
        let witness = start_scripted_witness(vec![
            ScriptedResponse::Raw(404, "{\"error\":\"no_checkpoints\"}".to_string()),
            ScriptedResponse::Receipt(fixture.first_keys(), fixture.first_epoch1.clone()),
        ])
        .await;
        let mut worker = CheckpointWorker::new(policy_config(
            &witness.base_url,
            &fixture.root_hex(),
            Some("2"),
        ))
        .expect("receipt worker");

        let halted = worker.step(snapshot.clone(), &db_path).await;
        assert!(
            matches!(halted, CheckpointStep::Halted { ref reason } if reason.contains("epoch_below_minimum")),
            "got {halted:?}"
        );
        assert_eq!(witness.request_count(), 2);
        assert!(matches!(
            worker.step(snapshot, &db_path).await,
            CheckpointStep::Halted { .. }
        ));
        assert_eq!(witness.request_count(), 2, "halt performed network IO");
    }

    #[tokio::test]
    async fn worker_accepts_fresh_key_rotation_on_new_receipt() {
        let dir = TempDir::new("receipt-rotation");
        let db_path = dir.path("decoy.db");
        let mut store = EventStore::open(&db_path).expect("open rotation store");
        append_rows(&mut store, "receipt-rotation", 1);
        let fixture = policy_fixture();
        let witness = start_scripted_witness(vec![
            ScriptedResponse::Raw(404, "{\"error\":\"no_checkpoints\"}".to_string()),
            ScriptedResponse::Receipt(fixture.first_keys(), fixture.first_epoch1.clone()),
            ScriptedResponse::LastHead,
            ScriptedResponse::Receipt(fixture.second_keys(), fixture.second_epoch2.clone()),
        ])
        .await;
        let mut worker = CheckpointWorker::new(policy_config(
            &witness.base_url,
            &fixture.root_hex(),
            Some("1"),
        ))
        .expect("rotation worker");

        assert!(matches!(
            worker
                .step(
                    store.checkpoint_snapshot().expect("first snapshot"),
                    &db_path
                )
                .await,
            CheckpointStep::Witnessed {
                checkpoint_seq: 1,
                ..
            }
        ));
        append_rows(&mut store, "receipt-rotation", 1);
        assert!(matches!(
            worker
                .step(
                    store.checkpoint_snapshot().expect("second snapshot"),
                    &db_path
                )
                .await,
            CheckpointStep::Witnessed {
                checkpoint_seq: 2,
                ..
            }
        ));
        assert_eq!(witness.request_count(), 4);
    }

    #[tokio::test]
    async fn worker_keeps_remote_epoch_histories_independent_by_store() {
        let first_dir = TempDir::new("independent-store-a");
        let second_dir = TempDir::new("independent-store-b");
        let first_db = first_dir.path("decoy.db");
        let second_db = second_dir.path("decoy.db");
        let first_store = EventStore::open(&first_db).expect("open first store");
        let second_store = EventStore::open(&second_db).expect("open second store");
        let first_snapshot = first_store.checkpoint_snapshot().expect("first snapshot");
        let second_snapshot = second_store.checkpoint_snapshot().expect("second snapshot");
        let fixture = policy_fixture();
        let first_head = signed_head(
            &first_snapshot,
            1,
            None,
            &fixture.second_keys(),
            fixture.second_epoch2.clone(),
        );
        let second_head = signed_head(
            &second_snapshot,
            1,
            None,
            &fixture.first_keys(),
            fixture.first_epoch1.clone(),
        );
        let witness = start_scripted_witness(vec![
            ScriptedResponse::Envelope(first_head),
            ScriptedResponse::Envelope(second_head),
        ])
        .await;
        let mut worker =
            CheckpointWorker::new(policy_config(&witness.base_url, &fixture.root_hex(), None))
                .expect("independent-store worker");

        assert_eq!(
            worker.step(first_snapshot.clone(), &first_db).await,
            CheckpointStep::Unchanged {
                head_rowid: first_snapshot.head_rowid
            }
        );
        assert_eq!(
            worker.step(second_snapshot.clone(), &second_db).await,
            CheckpointStep::Unchanged {
                head_rowid: second_snapshot.head_rowid
            }
        );
        assert_eq!(witness.request_count(), 2);
    }
}
