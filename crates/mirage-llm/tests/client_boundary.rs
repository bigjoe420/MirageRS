use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use mirage_llm::{LlmError, OllamaClient};

fn spawn_server(response: String, hits: Arc<AtomicUsize>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback fixture");
    let address = listener.local_addr().expect("fixture address");
    listener
        .set_nonblocking(true)
        .expect("nonblocking fixture listener");
    let handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    hits.fetch_add(1, Ordering::SeqCst);
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .expect("fixture read timeout");
                    let mut request = [0_u8; 1024];
                    let _ = stream.read(&mut request);
                    stream
                        .write_all(response.as_bytes())
                        .expect("write fixture response");
                    return;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("fixture accept failed: {error}"),
            }
        }
    });
    (address, handle)
}

fn response(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let (target_address, target) = spawn_server(
        response("200 OK", r#"{"models":[{"name":"qwen2.5:3b"}]}"#),
        Arc::clone(&target_hits),
    );
    let source_hits = Arc::new(AtomicUsize::new(0));
    let (source_address, source) = spawn_server(
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{target_address}/api/tags\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
        Arc::clone(&source_hits),
    );
    let client = OllamaClient::new(
        &format!("http://{source_address}"),
        "qwen2.5:3b",
        Duration::from_secs(5),
    )
    .expect("valid loopback test client");

    let result = client.is_serving().await;
    source.join().expect("source fixture thread");
    target.join().expect("redirect target fixture thread");

    assert!(matches!(result, Ok(false)), "redirect must not be followed");
    assert_eq!(source_hits.load(Ordering::SeqCst), 1);
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn ambient_proxy_is_not_used_for_loopback_model_requests() {
    let model_hits = Arc::new(AtomicUsize::new(0));
    let (model_address, model) = spawn_server(
        response("200 OK", r#"{"models":[{"name":"qwen2.5:3b"}]}"#),
        Arc::clone(&model_hits),
    );
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let (proxy_address, proxy) = spawn_server(
        response("200 OK", r#"{"models":[{"name":"qwen2.5:3b"}]}"#),
        Arc::clone(&proxy_hits),
    );

    let status = Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", "ambient_proxy_child", "--ignored", "--nocapture"])
        .env("MIRAGE_TEST_OLLAMA", model_address.to_string())
        .env("HTTP_PROXY", format!("http://{proxy_address}"))
        .env("HTTPS_PROXY", format!("http://{proxy_address}"))
        .env("ALL_PROXY", format!("http://{proxy_address}"))
        .env("NO_PROXY", "")
        .status()
        .expect("run isolated proxy fixture");
    model.join().expect("model fixture thread");
    proxy.join().expect("proxy fixture thread");

    assert!(status.success());
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);
    assert_eq!(model_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
#[ignore]
async fn ambient_proxy_child() {
    let endpoint = std::env::var("MIRAGE_TEST_OLLAMA").expect("parent-supplied endpoint");
    let client = OllamaClient::new(
        &format!("http://{endpoint}"),
        "qwen2.5:3b",
        Duration::from_secs(5),
    )
    .expect("valid loopback test client");
    assert!(matches!(client.is_serving().await, Ok(true)));
}

#[test]
fn forbidden_endpoint_fails_before_a_request_can_be_built() {
    let result = OllamaClient::new(
        "http://192.0.2.1:11434",
        "qwen2.5:3b",
        Duration::from_secs(5),
    );
    assert!(matches!(result, Err(LlmError::ForbiddenEndpoint(_))));
}
