use mirage_witness::liveness::config::{digest_token, Allowlist, StorePolicy};
use mirage_witness::liveness::monitor::LivenessMonitor;
use mirage_witness::liveness::store::{LivenessStore, Observation, SystemClock};
use mirage_witness::server::{serve_listener, serve_liveness_listener};
use mirage_witness::WitnessState;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ID: &str = "0123456789abcdef0123456789abcdef";
const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const READ_TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

async fn running_monitor(
    name: &str,
) -> (
    std::path::PathBuf,
    std::net::SocketAddr,
    tokio::task::JoinHandle<Result<(), String>>,
) {
    let path = std::env::temp_dir().join(format!(
        "mirage-liveness-http-{name}-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let policy = StorePolicy {
        store_id: ID.to_string(),
        heartbeat_digest: digest_token(TOKEN),
        expected_send_interval_secs: 30,
        late_after_secs: 90,
        retired: false,
    };
    let allowlist = Allowlist {
        stores: BTreeMap::from([(ID.to_string(), policy)]),
    };
    let now = Observation {
        wall_unix: 1_800_000_000,
        monotonic: Duration::ZERO,
    };
    let store = LivenessStore::open(&path, &allowlist, now).expect("store");
    let monitor = Arc::new(
        LivenessMonitor::open(store, allowlist, READ_TOKEN, Arc::new(SystemClock::new()))
            .expect("monitor"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let task = tokio::spawn(serve_liveness_listener(listener, monitor));
    (path, address, task)
}

async fn request(address: std::net::SocketAddr, raw: &[u8]) -> String {
    let mut stream = TcpStream::connect(address).await.expect("connect");
    stream.write_all(raw).await.expect("write");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .expect("response timeout")
        .expect("read response");
    String::from_utf8(response).expect("UTF-8 response")
}

fn heartbeat(status: &str) -> Vec<u8> {
    let body =
        format!("{{\"version\":1,\"store_id\":\"{ID}\",\"checkpoint_status\":\"{status}\"}}");
    format!(
        "POST /v1/heartbeat HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[tokio::test]
async fn isolated_routes_authenticate_persist_and_report_status() {
    let (path, address, task) = running_monitor("routes").await;
    let ok = request(address, &heartbeat("ok")).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let status = request(
        address,
        format!(
            "GET /v1/liveness HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {READ_TOKEN}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    assert!(status.contains("\"communication\":\"healthy\""), "{status}");

    let mut oversized_wrong_token =
        b"POST /v1/heartbeat HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nContent-Length: 1000\r\n\r\n".to_vec();
    oversized_wrong_token.extend_from_slice(&vec![b' '; 1000]);
    let unauthorized = request(address, &oversized_wrong_token).await;
    assert!(unauthorized.starts_with("HTTP/1.1 401"), "{unauthorized}");
    assert!(unauthorized.ends_with("{\"error\":\"unauthorized\"}"));
    let wrong_method = request(
        address,
        b"GET /v1/heartbeat HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(wrong_method.starts_with("HTTP/1.1 405"), "{wrong_method}");
    let ledger_path = request(address, b"GET /v1/head HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(ledger_path.starts_with("HTTP/1.1 404"), "{ledger_path}");
    task.abort();
    let _ = task.await;
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn silent_connections_exhaust_only_bounded_liveness_capacity() {
    let (path, address, task) = running_monitor("capacity").await;
    let mut clients = Vec::new();
    for _ in 0..16 {
        clients.push(TcpStream::connect(address).await.expect("connection slot"));
    }
    let excess = TcpStream::connect(address)
        .await
        .expect("excess TCP connect");
    let mut excess = excess;
    let mut bytes = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(2), excess.read_to_end(&mut bytes))
        .await
        .expect("excess connection must close promptly")
        .expect("read close");
    assert_eq!(read, 0);
    drop(clients);

    let mut accepted = None;
    for _ in 0..20 {
        let mut stream = TcpStream::connect(address).await.expect("reconnect");
        stream
            .write_all(&heartbeat("ok"))
            .await
            .expect("write retry");
        let mut response = Vec::new();
        if tokio::time::timeout(
            Duration::from_millis(100),
            stream.read_to_end(&mut response),
        )
        .await
        .is_ok()
            && String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200")
        {
            accepted = Some(response);
            break;
        }
    }
    assert!(
        accepted.is_some(),
        "capacity did not recover after disconnects"
    );
    task.abort();
    let _ = task.await;
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn full_ledger_connection_budget_does_not_block_liveness() {
    let (path, liveness_address, liveness_task) = running_monitor("independent-capacity").await;
    let ledger_path = std::env::temp_dir().join(format!(
        "mirage-liveness-independent-ledger-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&ledger_path);
    let root = mirage_pq::OfflineRootKeypair::generate().expect("root keygen");
    let online = mirage_pq::OnlineSigningKeys::generate().expect("online keygen");
    let certificate = root
        .issue_root_cert(
            &online.verifying_keys(),
            1,
            1_700_000_000,
            1_950_000_000,
            "liveness-isolation-test",
        )
        .expect("certificate");
    let state = Arc::new(
        WitnessState::open(
            &ledger_path,
            online,
            certificate,
            "push-push-push-push-push-push-push-push",
            &root.verifying_key_hex(),
            1,
        )
        .expect("ledger state"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("ledger bind");
    let ledger_address = listener.local_addr().expect("ledger address");
    let ledger_task = tokio::spawn(serve_listener(listener, state));
    let mut clients = Vec::new();
    for _ in 0..64 {
        clients.push(
            TcpStream::connect(ledger_address)
                .await
                .expect("ledger slot"),
        );
    }
    let mut excess = TcpStream::connect(ledger_address)
        .await
        .expect("excess ledger connection");
    let mut bytes = Vec::new();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), excess.read_to_end(&mut bytes))
            .await
            .expect("excess ledger close")
            .expect("read excess ledger"),
        0
    );
    let response = request(liveness_address, &heartbeat("ok")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    drop(clients);
    ledger_task.abort();
    liveness_task.abort();
    let _ = ledger_task.await;
    let _ = liveness_task.await;
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(ledger_path);
}

#[tokio::test]
async fn ledger_database_bytes_are_untouched_by_liveness_requests() {
    let (path, address, task) = running_monitor("isolation").await;
    let ledger = std::env::temp_dir().join(format!(
        "mirage-liveness-http-ledger-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&ledger);
    let connection = rusqlite::Connection::open(&ledger).expect("ledger");
    connection
        .execute_batch("CREATE TABLE witnessed_checkpoints (store_id TEXT); INSERT INTO witnessed_checkpoints VALUES ('preserved');")
        .expect("ledger schema");
    drop(connection);
    let before = std::fs::read(&ledger).expect("ledger before");
    assert!(request(address, &heartbeat("halted"))
        .await
        .starts_with("HTTP/1.1 200"));
    let after = std::fs::read(&ledger).expect("ledger after");
    assert_eq!(before, after);
    let liveness = rusqlite::Connection::open(&path).expect("liveness database");
    let halted: i64 = liveness
        .query_row(
            "SELECT halt_latched FROM liveness_current WHERE store_id = ?1",
            [ID],
            |row| row.get(0),
        )
        .expect("latched halt");
    assert_eq!(halted, 1);
    task.abort();
    let _ = task.await;
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(ledger);
}
