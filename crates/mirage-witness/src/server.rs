//! Minimal defensive HTTP/1.1 transport over tokio TCP for the witness.

use crate::{HttpReply, HttpRequest, WitnessState, MAX_BODY_BYTES, MAX_HEADER_BYTES};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const MAX_BLOCKING_WORKERS: usize = 8;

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
) {
    let io = async {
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

/// Serve until the listener closes or the task is aborted by its owner.
pub async fn serve_listener(listener: TcpListener, state: Arc<WitnessState>) {
    let blocking_workers = Arc::new(Semaphore::new(MAX_BLOCKING_WORKERS));
    loop {
        if let Ok((stream, _)) = listener.accept().await {
            let state = Arc::clone(&state);
            let blocking_workers = Arc::clone(&blocking_workers);
            tokio::spawn(serve_connection(stream, state, blocking_workers));
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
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
