//! Minimal defensive HTTP/1.1 transport over tokio TCP for the witness.

use crate::liveness::monitor::{AuthenticatedHeartbeat, LivenessMonitor};
use crate::{HttpReply, HttpRequest, WitnessState, MAX_BODY_BYTES, MAX_HEADER_BYTES};
use std::io::ErrorKind;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_LEDGER_CONNECTIONS: usize = 64;
const MAX_LEDGER_WORKERS: usize = 8;
const MAX_LIVENESS_CONNECTIONS: usize = 16;
const MAX_LIVENESS_WORKERS: usize = 2;
const MAX_CONSECUTIVE_ACCEPT_ERRORS: u32 = 32;

struct AcceptErrorPolicy {
    consecutive_errors: u32,
}

enum AcceptFailure {
    Retry(Duration),
    Fatal(String),
}

use std::time::Duration;

impl AcceptErrorPolicy {
    fn new() -> Self {
        Self {
            consecutive_errors: 0,
        }
    }

    fn accepted(&mut self) {
        self.consecutive_errors = 0;
    }

    fn failed(&mut self, kind: ErrorKind) -> AcceptFailure {
        if matches!(kind, ErrorKind::InvalidInput | ErrorKind::AddrNotAvailable) {
            return AcceptFailure::Fatal(format!("unusable listener: {kind}"));
        }
        self.consecutive_errors = self.consecutive_errors.saturating_add(1);
        if self.consecutive_errors >= MAX_CONSECUTIVE_ACCEPT_ERRORS {
            return AcceptFailure::Fatal("accept failed 32 consecutive times".to_string());
        }
        let exponent = self.consecutive_errors.saturating_sub(1).min(5);
        AcceptFailure::Retry(Duration::from_millis(
            50u64.saturating_mul(1u64 << exponent).min(1_000),
        ))
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn plain_error(status: u16, code: &str) -> HttpReply {
    HttpReply {
        status,
        body: format!("{{\"error\":\"{code}\"}}"),
    }
}

async fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpReply> {
    let mut buf = Vec::with_capacity(2048);
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(plain_error(431, "headers_too_large"));
        }
        let mut chunk = [0u8; 1024];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| plain_error(400, "read_failed"))?;
        if n == 0 {
            return Err(plain_error(400, "unexpected_eof"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    if header_end > MAX_HEADER_BYTES {
        return Err(plain_error(431, "headers_too_large"));
    }
    let header_text = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| plain_error(400, "non_utf8_headers"))?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || path.is_empty()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || parts.next().is_some()
    {
        return Err(plain_error(400, "bad_request_line"));
    }
    let method = method.to_string();
    let path = path.to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return Err(plain_error(400, "bad_header"));
        };
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    if headers.iter().any(|(name, _)| name == "transfer-encoding") {
        return Err(plain_error(400, "unsupported_transfer_encoding"));
    }
    let content_lengths: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k == "content-length")
        .map(|(_, v)| v.as_str())
        .collect();
    if content_lengths.len() > 1 {
        return Err(plain_error(400, "duplicate_content_length"));
    }
    let content_len: usize = match content_lengths.first() {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| plain_error(400, "bad_content_length"))?,
        None => 0,
    };
    if content_len > MAX_BODY_BYTES {
        return Err(plain_error(413, "body_too_large"));
    }
    let already = buf.len() - header_end;
    if already > content_len {
        return Err(plain_error(400, "body_exceeds_content_length"));
    }
    let mut body = buf[header_end..].to_vec();
    let mut remaining = content_len - already;
    while remaining > 0 {
        let want = remaining.min(4096);
        let mut chunk = [0u8; 4096];
        let n = stream
            .read(&mut chunk[..want])
            .await
            .map_err(|_| plain_error(400, "body_read_failed"))?;
        if n == 0 {
            return Err(plain_error(400, "body_eof"));
        }
        body.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

async fn write_reply(stream: &mut TcpStream, reply: &HttpReply) {
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        reply.status,
        reason_phrase(reply.status),
        reply.body.len(),
        reply.body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

pub async fn serve_connection(
    mut stream: TcpStream,
    state: Arc<WitnessState>,
    blocking_workers: Arc<Semaphore>,
    connection_permit: OwnedSemaphorePermit,
) {
    let io = async {
        let _connection_permit = connection_permit;
        let req = match read_request(&mut stream).await {
            Ok(req) => req,
            Err(reply) => {
                write_reply(&mut stream, &reply).await;
                return;
            }
        };
        let permit = match blocking_workers.acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                write_reply(
                    &mut stream,
                    &plain_error(500, "blocking_worker_unavailable"),
                )
                .await;
                return;
            }
        };
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            state.handle(&req)
        });
        let reply = match worker.await {
            Ok(reply) => reply,
            Err(_) => plain_error(500, "blocking_worker_failed"),
        };
        write_reply(&mut stream, &reply).await;
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), io).await;
}

/// Serve until a fatal accept-policy failure or cancellation by the owner.
pub async fn serve_listener(listener: TcpListener, state: Arc<WitnessState>) -> Result<(), String> {
    let blocking_workers = Arc::new(Semaphore::new(MAX_LEDGER_WORKERS));
    let connections = Arc::new(Semaphore::new(MAX_LEDGER_CONNECTIONS));
    let mut policy = AcceptErrorPolicy::new();
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                policy.accepted();
                let Ok(connection_permit) = Arc::clone(&connections).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                tokio::spawn(serve_connection(
                    stream,
                    Arc::clone(&state),
                    Arc::clone(&blocking_workers),
                    connection_permit,
                ));
            }
            Err(error) => match policy.failed(error.kind()) {
                AcceptFailure::Retry(delay) => tokio::time::sleep(delay).await,
                AcceptFailure::Fatal(message) => return Err(message),
            },
        }
    }
}

enum AuthenticatedLivenessRequest {
    Heartbeat(AuthenticatedHeartbeat),
    Status,
}

async fn serve_liveness_connection(
    mut stream: TcpStream,
    monitor: Arc<LivenessMonitor>,
    workers: Arc<Semaphore>,
    connection_permit: OwnedSemaphorePermit,
) {
    let io = async {
        let request = match read_request(&mut stream).await {
            Ok(request) => request,
            Err(reply) => {
                write_reply(&mut stream, &reply).await;
                return;
            }
        };
        let received = match monitor.observe() {
            Ok(observation) => observation,
            Err(_) => {
                write_reply(&mut stream, &plain_error(500, "clock_unavailable")).await;
                return;
            }
        };
        let authenticated = match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/v1/heartbeat") => monitor
                .authenticate_heartbeat(&request.headers, &request.body, received)
                .map(AuthenticatedLivenessRequest::Heartbeat),
            ("GET", "/v1/liveness") => monitor
                .authenticate_status(&request.headers)
                .map(|()| AuthenticatedLivenessRequest::Status),
            (_, "/v1/heartbeat" | "/v1/liveness") => Err(plain_error(405, "method_not_allowed")),
            _ => Err(plain_error(404, "not_found")),
        };
        let authenticated = match authenticated {
            Ok(authenticated) => authenticated,
            Err(reply) => {
                write_reply(&mut stream, &reply).await;
                return;
            }
        };
        let worker_permit = match Arc::clone(&workers).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                write_reply(
                    &mut stream,
                    &plain_error(503, "liveness_worker_unavailable"),
                )
                .await;
                return;
            }
        };
        let worker = tokio::task::spawn_blocking(move || {
            let _permits = (connection_permit, worker_permit);
            match authenticated {
                AuthenticatedLivenessRequest::Heartbeat(heartbeat) => {
                    monitor.persist_heartbeat(heartbeat)
                }
                AuthenticatedLivenessRequest::Status => monitor.status(),
            }
        });
        let reply = match worker.await {
            Ok(reply) => reply,
            Err(_) => plain_error(500, "liveness_worker_failed"),
        };
        write_reply(&mut stream, &reply).await;
    };
    let _ = tokio::time::timeout(Duration::from_secs(10), io).await;
}

pub async fn serve_liveness_listener(
    listener: TcpListener,
    monitor: Arc<LivenessMonitor>,
) -> Result<(), String> {
    let workers = Arc::new(Semaphore::new(MAX_LIVENESS_WORKERS));
    let connections = Arc::new(Semaphore::new(MAX_LIVENESS_CONNECTIONS));
    let mut policy = AcceptErrorPolicy::new();
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                policy.accepted();
                let Ok(connection_permit) = Arc::clone(&connections).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                tokio::spawn(serve_liveness_connection(
                    stream,
                    Arc::clone(&monitor),
                    Arc::clone(&workers),
                    connection_permit,
                ));
            }
            Err(error) => match policy.failed(error.kind()) {
                AcceptFailure::Retry(delay) => tokio::time::sleep(delay).await,
                AcceptFailure::Fatal(message) => return Err(message),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parse_raw(request: &'static [u8]) -> Result<HttpRequest, HttpReply> {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            stream.write_all(request).await.expect("write request");
            stream.shutdown().await.expect("shutdown");
        });
        let (mut server, _) = listener.accept().await.expect("accept");
        let parsed = read_request(&mut server).await;
        client.await.expect("client task");
        parsed
    }

    #[test]
    fn accept_errors_use_bounded_retry_and_fatal_thresholds() {
        let mut policy = AcceptErrorPolicy::new();
        let expected = [50, 100, 200, 400, 800, 1000];
        for (index, milliseconds) in expected.into_iter().enumerate() {
            match policy.failed(ErrorKind::PermissionDenied) {
                AcceptFailure::Retry(delay) => {
                    assert_eq!(
                        delay,
                        Duration::from_millis(milliseconds),
                        "failure {index}"
                    )
                }
                AcceptFailure::Fatal(error) => panic!("unexpected fatal error: {error}"),
            }
        }
        policy.accepted();
        match policy.failed(ErrorKind::ConnectionAborted) {
            AcceptFailure::Retry(delay) => assert_eq!(delay, Duration::from_millis(50)),
            AcceptFailure::Fatal(error) => panic!("unexpected fatal error: {error}"),
        }
        for fatal_kind in [ErrorKind::InvalidInput, ErrorKind::AddrNotAvailable] {
            assert!(matches!(policy.failed(fatal_kind), AcceptFailure::Fatal(_)));
        }
        let mut exhausted = AcceptErrorPolicy::new();
        for _ in 0..31 {
            assert!(matches!(
                exhausted.failed(ErrorKind::PermissionDenied),
                AcceptFailure::Retry(_)
            ));
        }
        assert!(matches!(
            exhausted.failed(ErrorKind::PermissionDenied),
            AcceptFailure::Fatal(_)
        ));
    }

    #[tokio::test]
    async fn authentication_precedes_zero_available_liveness_workers() {
        use crate::liveness::config::{digest_token, Allowlist, StorePolicy};
        use crate::liveness::store::{LivenessStore, Observation, SystemClock};
        use std::collections::BTreeMap;

        const STORE_ID: &str = "0123456789abcdef0123456789abcdef";
        const TOKEN: &str = "0123456789abcdef0123456789abcdef";
        let path = std::env::temp_dir().join(format!(
            "mirage-liveness-zero-worker-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let policy = StorePolicy {
            store_id: STORE_ID.to_string(),
            heartbeat_digest: digest_token(TOKEN),
            expected_send_interval_secs: 30,
            late_after_secs: 90,
            retired: false,
        };
        let allowlist = Allowlist {
            stores: BTreeMap::from([(STORE_ID.to_string(), policy)]),
        };
        let store = LivenessStore::open(
            &path,
            &allowlist,
            Observation {
                wall_unix: 1_800_000_000,
                monotonic: Duration::ZERO,
            },
        )
        .expect("store");
        let monitor = Arc::new(
            LivenessMonitor::open(
                store,
                allowlist,
                "read-read-read-read-read-read-read-read",
                Arc::new(SystemClock::new()),
            )
            .expect("monitor"),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        for (token, expected) in [("wrong", 401), (TOKEN, 503)] {
            let client = TcpStream::connect(address);
            let (server, client) = tokio::join!(listener.accept(), client);
            let server = server.expect("accept").0;
            let mut client = client.expect("connect");
            let body = format!(
                "{{\"version\":1,\"store_id\":\"{STORE_ID}\",\"checkpoint_status\":\"halted\"}}"
            );
            let raw = format!(
                "POST /v1/heartbeat HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            client.write_all(raw.as_bytes()).await.expect("write");
            tokio::spawn(serve_liveness_connection(
                server,
                Arc::clone(&monitor),
                Arc::new(Semaphore::new(0)),
                Arc::new(Semaphore::new(1))
                    .try_acquire_owned()
                    .expect("permit"),
            ));
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.expect("response");
            let response = String::from_utf8(response).expect("UTF-8");
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected}")),
                "{response}"
            );
        }
        let status = monitor.status();
        assert!(status.body.contains("\"halt_latch_pending\":true"));
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn rejects_transfer_encoding_instead_of_guessing_body_framing() {
        let error = match parse_raw(
            b"POST /v1/checkpoints HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await
        {
            Ok(_) => panic!("transfer encoding must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.status, 400);
        assert!(error.body.contains("unsupported_transfer_encoding"));
    }

    #[tokio::test]
    async fn rejects_malformed_request_lines_and_unsupported_versions() {
        for request in [
            &b"GET /v1/head HTTP/1.1 extra\r\nHost: localhost\r\n\r\n"[..],
            &b"GET /v1/head HTTP/2.0\r\nHost: localhost\r\n\r\n"[..],
            &b"GET /v1/head\r\nHost: localhost\r\n\r\n"[..],
        ] {
            let error = match parse_raw(request).await {
                Ok(_) => panic!("malformed request line must be rejected"),
                Err(error) => error,
            };
            assert_eq!(error.status, 400);
            assert!(error.body.contains("bad_request_line"));
        }
    }
}
