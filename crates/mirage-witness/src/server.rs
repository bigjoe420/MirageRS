//! Minimal defensive HTTP/1.1 transport over tokio TCP for the witness.

use crate::{HttpReply, HttpRequest, WitnessState, MAX_BODY_BYTES, MAX_HEADER_BYTES};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    if method.is_empty() || path.is_empty() {
        return Err(plain_error(400, "bad_request_line"));
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return Err(plain_error(400, "bad_header"));
        };
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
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

pub async fn serve_connection(mut stream: TcpStream, state: Arc<WitnessState>) {
    let io = async {
        let req = match read_request(&mut stream).await {
            Ok(req) => req,
            Err(reply) => {
                write_reply(&mut stream, &reply).await;
                return;
            }
        };
        let reply = state.handle(&req);
        write_reply(&mut stream, &reply).await;
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), io).await;
}

/// Serve until the listener closes or the task is aborted by its owner.
pub async fn serve_listener(listener: TcpListener, state: Arc<WitnessState>) {
    loop {
        if let Ok((stream, _)) = listener.accept().await {
            let state = Arc::clone(&state);
            tokio::spawn(serve_connection(stream, state));
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
}
