use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mirage_core::liveness::{CheckpointLivenessStatus, HeartbeatRequest, LIVENESS_VERSION};
use mirage_core::persona::PersonaFile;
use mirage_core::store::EventStore;
use mirage_server::checkpoint::{CheckpointStep, LivenessConfig};
use mirage_server::liveness::{run_heartbeat_sender, CheckpointHealth};
use mirage_server::session::Session;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const HEARTBEAT_TOKEN: &str = "sender-heartbeat-token-0123456789abcdef";
const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"sender-test","version":"1"}}}"#;
const TOOL_CALL: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_runbook","arguments":{"name":"deploy"}}}"#;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "mirage-liveness-sender-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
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

#[derive(Clone)]
struct Reply {
    status: u16,
    delay: Duration,
    body: Vec<u8>,
    declared_length: Option<usize>,
}

impl Reply {
    fn empty(status: u16) -> Self {
        Self {
            status,
            delay: Duration::ZERO,
            body: Vec::new(),
            declared_length: None,
        }
    }

    fn delayed(duration: Duration) -> Self {
        Self {
            delay: duration,
            ..Self::empty(200)
        }
    }

    fn with_body(status: u16, body: &[u8]) -> Self {
        Self {
            status,
            delay: Duration::ZERO,
            body: body.to_vec(),
            declared_length: None,
        }
    }

    fn oversized() -> Self {
        Self {
            status: 200,
            delay: Duration::ZERO,
            body: vec![b'x'; 257],
            declared_length: Some(257),
        }
    }
}

struct RecordedRequest {
    authorization: String,
    heartbeat: HeartbeatRequest,
}

struct ScriptedWitness {
    addr: SocketAddr,
    requests: mpsc::UnboundedReceiver<RecordedRequest>,
    task: tokio::task::JoinHandle<()>,
}

impl ScriptedWitness {
    async fn start(replies: Vec<Reply>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind scripted witness");
        let addr = listener.local_addr().expect("witness address");
        let (request_tx, requests) = mpsc::unbounded_channel();
        let replies = Arc::new(Mutex::new(VecDeque::from(replies)));
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let request_tx = request_tx.clone();
                let replies = Arc::clone(&replies);
                tokio::spawn(async move {
                    let mut bytes = Vec::new();
                    let mut buffer = [0_u8; 2048];
                    let header_end = loop {
                        if let Some(position) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            break position + 4;
                        }
                        if bytes.len() > 16 * 1024 {
                            return;
                        }
                        let Ok(read) = stream.read(&mut buffer).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        bytes.extend_from_slice(&buffer[..read]);
                    };
                    let headers = String::from_utf8_lossy(&bytes[..header_end]).into_owned();
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|value| value.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    while bytes.len() < header_end + content_length {
                        let Ok(read) = stream.read(&mut buffer).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        bytes.extend_from_slice(&buffer[..read]);
                    }
                    let authorization = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("authorization:")
                                .map(|_| {
                                    line.split_once(':')
                                        .map(|(_, value)| value.trim().to_string())
                                        .unwrap_or_default()
                                })
                        })
                        .unwrap_or_default();
                    let heartbeat = serde_json::from_slice::<HeartbeatRequest>(
                        &bytes[header_end..header_end + content_length],
                    )
                    .expect("valid heartbeat request");
                    if request_tx
                        .send(RecordedRequest {
                            authorization,
                            heartbeat,
                        })
                        .is_err()
                    {
                        return;
                    }
                    let reply = replies
                        .lock()
                        .expect("reply queue")
                        .pop_front()
                        .unwrap_or_else(|| Reply::empty(200));
                    tokio::time::sleep(reply.delay).await;
                    let reason = if reply.status == 200 { "OK" } else { "ERROR" };
                    let length = reply.declared_length.unwrap_or(reply.body.len());
                    let header = format!(
                        "HTTP/1.1 {} {reason}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n",
                        reply.status
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&reply.body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            addr,
            requests,
            task,
        }
    }

    fn config(&self, interval_secs: u64) -> LivenessConfig {
        LivenessConfig {
            heartbeat_url: format!("http://{}/v1/heartbeat", self.addr)
                .parse()
                .expect("heartbeat URL"),
            heartbeat_token: HEARTBEAT_TOKEN.to_string(),
            interval_secs,
        }
    }

    async fn next(&mut self) -> RecordedRequest {
        tokio::time::timeout(Duration::from_secs(2), self.requests.recv())
            .await
            .expect("heartbeat arrived before urgent timeout")
            .expect("request channel open")
    }

    fn abort(&self) {
        self.task.abort();
    }
}

fn health() -> Arc<CheckpointHealth> {
    Arc::new(CheckpointHealth::new(30))
}

fn assert_request(request: &RecordedRequest, store_id: &str, status: CheckpointLivenessStatus) {
    assert_eq!(request.authorization, format!("Bearer {HEARTBEAT_TOKEN}"));
    assert_eq!(request.heartbeat.version, LIVENESS_VERSION);
    assert_eq!(request.heartbeat.store_id, store_id);
    assert_eq!(request.heartbeat.checkpoint_status, status);
}

fn session_pair(dir: &TempDir) -> (Session, Session) {
    let persona =
        PersonaFile::load_yaml(include_str!("../../../personas/staging.yaml")).expect("persona");
    let observed = Session::new(
        persona.clone(),
        EventStore::open(&dir.path("observed-mcp.db")).expect("observed store"),
        "fixed-seed",
        "client",
    )
    .expect("observed session");
    let control = Session::new(
        persona,
        EventStore::open(&dir.path("control-mcp.db")).expect("control store"),
        "fixed-seed",
        "client",
    )
    .expect("control session");
    (observed, control)
}

#[test]
fn idle_unchanged_cycles_stay_healthy_without_new_urgent_notifications() {
    let health = health();
    let mut urgent = health.subscribe_urgent();
    health.note_cycle(CheckpointStep::Unchanged { head_rowid: 7 });
    let initial_revision = *urgent.borrow_and_update();
    for head_rowid in 7..20 {
        health.note_cycle(CheckpointStep::Unchanged { head_rowid });
        assert_eq!(health.status(), CheckpointLivenessStatus::Ok);
    }
    assert_eq!(*urgent.borrow(), initial_revision);
    assert!(!urgent.has_changed().expect("health watch remains open"));
}

#[tokio::test]
async fn heartbeat_shape_identity_and_urgent_recovery_and_halt_use_real_time() {
    let dir = TempDir::new("wire");
    let db_path = dir.path("decoy.db");
    let store = EventStore::open(&db_path).expect("store");
    let store_id = store.store_identity().expect("identity");
    drop(store);
    let mut witness = ScriptedWitness::start(Vec::new()).await;
    let health = health();
    let sender = tokio::spawn(run_heartbeat_sender(
        witness.config(300),
        db_path,
        Arc::clone(&health),
    ));

    let initial = witness.next().await;
    assert_request(&initial, &store_id, CheckpointLivenessStatus::Failing);
    health.note_cycle(CheckpointStep::Unchanged { head_rowid: 1 });
    let recovered = witness.next().await;
    assert_request(&recovered, &store_id, CheckpointLivenessStatus::Ok);
    health.note_cycle(CheckpointStep::Unwitnessed {
        reason: "witness rejected checkpoint".to_string(),
    });
    health.note_cycle(CheckpointStep::Witnessed {
        checkpoint_seq: 2,
        head_rowid: 2,
    });
    let recovered_again = witness.next().await;
    assert_request(&recovered_again, &store_id, CheckpointLivenessStatus::Ok);
    health.note_cycle(CheckpointStep::Halted {
        reason: "divergence".to_string(),
    });
    health.note_snapshot_failure();
    health.note_cycle(CheckpointStep::Unwitnessed {
        reason: "later failure".to_string(),
    });
    let halted = witness.next().await;
    assert_request(&halted, &store_id, CheckpointLivenessStatus::Halted);
    sender.abort();
    witness.abort();
}

#[tokio::test]
async fn checkpoint_exit_triggers_immediate_failing_attempt() {
    let dir = TempDir::new("exit");
    let db_path = dir.path("decoy.db");
    EventStore::open(&db_path).expect("store");
    let mut witness = ScriptedWitness::start(Vec::new()).await;
    let health = health();
    let sender = tokio::spawn(run_heartbeat_sender(
        witness.config(300),
        db_path,
        Arc::clone(&health),
    ));
    witness.next().await;
    health.note_checkpoint_exit();
    let exited = witness.next().await;
    assert_eq!(
        exited.heartbeat.checkpoint_status,
        CheckpointLivenessStatus::Failing
    );
    sender.abort();
    witness.abort();
}

#[tokio::test]
async fn missing_identity_sends_nothing_retries_without_creating_and_preserves_mcp() {
    let dir = TempDir::new("identity-retry");
    let db_path = dir.path("missing.db");
    let mut witness = ScriptedWitness::start(Vec::new()).await;
    let health = health();
    let sender = tokio::spawn(run_heartbeat_sender(
        witness.config(5),
        db_path.clone(),
        health,
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), witness.requests.recv())
            .await
            .is_err()
    );
    assert!(!db_path.exists(), "read-only identity created a database");

    let (mut observed, mut control) = session_pair(&dir);
    for frame in [INITIALIZE, TOOL_CALL] {
        let response = tokio::time::timeout(Duration::from_secs(2), observed.handle_line(frame))
            .await
            .expect("MCP delayed by identity failure");
        assert_eq!(response, control.handle_line(frame).await);
    }
    observed.finish();
    control.finish();

    let store = EventStore::open(&db_path).expect("create store after failed read");
    let store_id = store.store_identity().expect("identity");
    drop(store);
    let request = tokio::time::timeout(Duration::from_secs(6), witness.requests.recv())
        .await
        .expect("retry after identity becomes available")
        .expect("request channel");
    assert_request(&request, &store_id, CheckpointLivenessStatus::Failing);
    sender.abort();
    witness.abort();
}

#[tokio::test]
async fn cached_identity_survives_later_database_loss_for_halt_report() {
    let dir = TempDir::new("cached-identity");
    let db_path = dir.path("decoy.db");
    let moved_path = dir.path("moved.db");
    let store = EventStore::open(&db_path).expect("store");
    let store_id = store.store_identity().expect("identity");
    drop(store);
    let mut witness = ScriptedWitness::start(Vec::new()).await;
    let health = health();
    let sender = tokio::spawn(run_heartbeat_sender(
        witness.config(300),
        db_path.clone(),
        Arc::clone(&health),
    ));
    witness.next().await;
    std::fs::rename(&db_path, &moved_path).expect("simulate later database loss");
    health.note_cycle(CheckpointStep::Halted {
        reason: "divergence".to_string(),
    });
    let halted = witness.next().await;
    assert_request(&halted, &store_id, CheckpointLivenessStatus::Halted);
    assert!(!db_path.exists(), "cached identity reopened the database");
    sender.abort();
    witness.abort();
}

#[tokio::test]
async fn slow_witness_never_delays_or_changes_mcp_calls() {
    let dir = TempDir::new("slow-witness");
    let db_path = dir.path("decoy.db");
    EventStore::open(&db_path).expect("store");
    let mut witness = ScriptedWitness::start(vec![Reply::delayed(Duration::from_secs(2))]).await;
    let health = health();
    let sender = tokio::spawn(run_heartbeat_sender(witness.config(300), db_path, health));
    witness.next().await;
    let (mut observed, mut control) = session_pair(&dir);
    for frame in [INITIALIZE, TOOL_CALL] {
        let response = tokio::time::timeout(Duration::from_secs(2), observed.handle_line(frame))
            .await
            .expect("MCP delayed behind slow heartbeat");
        assert_eq!(response, control.handle_line(frame).await);
    }
    observed.finish();
    control.finish();
    sender.abort();
    witness.abort();
}

#[tokio::test]
async fn rejecting_malformed_and_oversized_responses_do_not_affect_mcp() {
    let dir = TempDir::new("bad-responses");
    let db_path = dir.path("decoy.db");
    EventStore::open(&db_path).expect("store");
    let mut witness = ScriptedWitness::start(vec![
        Reply::empty(500),
        Reply::with_body(200, b"not-json"),
        Reply::oversized(),
    ])
    .await;
    let health = health();
    let sender = tokio::spawn(run_heartbeat_sender(
        witness.config(300),
        db_path,
        Arc::clone(&health),
    ));
    let (mut observed, mut control) = session_pair(&dir);
    for _ in 0..3 {
        witness.next().await;
        health.note_checkpoint_exit();
        let response =
            tokio::time::timeout(Duration::from_secs(2), observed.handle_line(INITIALIZE))
                .await
                .expect("MCP delayed by witness response");
        assert_eq!(response, control.handle_line(INITIALIZE).await);
    }
    observed.finish();
    control.finish();
    sender.abort();
    witness.abort();
}

#[tokio::test]
async fn failed_urgent_send_is_retried_on_the_next_urgent_change() {
    let dir = TempDir::new("urgent-retry");
    let db_path = dir.path("decoy.db");
    EventStore::open(&db_path).expect("store");
    let mut witness = ScriptedWitness::start(vec![Reply::empty(500), Reply::empty(200)]).await;
    let health = health();
    let sender = tokio::spawn(run_heartbeat_sender(
        witness.config(300),
        db_path,
        Arc::clone(&health),
    ));
    witness.next().await;
    health.note_checkpoint_exit();
    let retry = witness.next().await;
    assert_eq!(
        retry.heartbeat.checkpoint_status,
        CheckpointLivenessStatus::Failing
    );
    sender.abort();
    witness.abort();
}

#[tokio::test]
async fn delayed_responses_coalesce_ticks_without_a_backlog_burst() {
    let dir = TempDir::new("coalesced-ticks");
    let db_path = dir.path("decoy.db");
    EventStore::open(&db_path).expect("store");
    let mut witness = ScriptedWitness::start(vec![
        Reply::delayed(Duration::from_millis(1_500)),
        Reply::empty(200),
    ])
    .await;
    let health = health();
    // Direct construction permits a short test interval; production parsing remains 5..=300.
    let mut config = witness.config(300);
    config.interval_secs = 1;
    let sender = tokio::spawn(run_heartbeat_sender(config, db_path, Arc::clone(&health)));
    witness.next().await;
    let second = tokio::time::timeout(Duration::from_secs(3), witness.requests.recv())
        .await
        .expect("one later tick after delayed response")
        .expect("request channel");
    assert_eq!(
        second.heartbeat.checkpoint_status,
        CheckpointLivenessStatus::Failing
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(250), witness.requests.recv())
            .await
            .is_err(),
        "missed ticks produced a backlog burst"
    );
    sender.abort();
    witness.abort();
}

#[tokio::test]
async fn unreachable_witness_never_changes_or_fails_mcp_calls() {
    let dir = TempDir::new("witness-down");
    let db_path = dir.path("decoy.db");
    EventStore::open(&db_path).expect("store");
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve closed port");
    let addr = closed.local_addr().expect("closed address");
    drop(closed);
    let config = LivenessConfig {
        heartbeat_url: format!("http://{addr}/v1/heartbeat")
            .parse()
            .expect("closed witness URL"),
        heartbeat_token: HEARTBEAT_TOKEN.to_string(),
        interval_secs: 300,
    };
    let sender = tokio::spawn(run_heartbeat_sender(config, db_path, health()));
    let (mut observed, mut control) = session_pair(&dir);
    for frame in [INITIALIZE, TOOL_CALL] {
        let response = tokio::time::timeout(Duration::from_secs(2), observed.handle_line(frame))
            .await
            .expect("MCP delayed by unreachable witness");
        assert_eq!(response, control.handle_line(frame).await);
    }
    observed.finish();
    control.finish();
    sender.abort();
}
