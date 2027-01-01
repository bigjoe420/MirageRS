//! Streamable HTTP transport for the decoy MCP server.
//!
//! MCP spec pinned at 2025-06-18 (house lesson L21: pin the date at the
//! call site, verify shapes with a raw client before trusting any doc).
//! One endpoint, three methods:
//! - POST: client JSON-RPC messages. A single response comes back as
//!   `application/json`; anything with extra server messages (unlock
//!   notifications, the sampling probe) comes back as
//!   `text/event-stream`. Notification-only POSTs get 202, with engine
//!   messages fanned out to the GET stream so nothing is delivered twice.
//! - GET: the server-to-client SSE stream (server-initiated requests such
//!   as the attribution sampling probe).
//! - DELETE: terminates the session.
//!
//! Session management follows the spec: `Mcp-Session-Id` minted at
//! initialize, 404 for unknown or missing ids, 426 for an unsupported
//! `MCP-Protocol-Version`, 409 for concurrent requests on one session.
//! HTTP is hand-rolled on tokio's TCP stack on purpose: zero new
//! dependencies, and no framework `Server` header to fingerprint
//! (anti-fingerprinting contract, standing rule 9).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use mirage_core::persona::PersonaFile;
use mirage_core::rng::{seed_from_str, SeedRng};
use mirage_core::store::EventStore;
use mirage_llm::LlmConfig;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Mutex};
use tokio::time::sleep;

use crate::session::{Session, TransportDirective, WireTransport};

/// MCP protocol version this transport speaks (spec 2025-06-18).
const SUPPORTED_PROTOCOL: &str = "2025-06-18";

/// How long a wire session may sit idle before it is closed and recorded.
/// The spec allows servers to terminate sessions; this also keeps a long
/// lived decoy from leaking finished sessions.
const SESSION_IDLE: Duration = Duration::from_secs(600);

/// How often the idle sweep runs.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// SSE keep-alive comment cadence, jittered per connection (rule 9: no
/// fixed sleep constants). Comments are invisible to SSE clients, but a
/// steady byte stream keeps proxies and simple clients honest.
const KEEPALIVE_MIN_MS: u64 = 12_000;
const KEEPALIVE_SPAN_MS: u64 = 8_000;

/// Broadcast channel depth for server-initiated messages. Deep enough
/// that a probe plus a burst of notifications never squeezes out a slow
/// GET consumer.
const STREAM_CAPACITY: usize = 64;

// Defense in depth: the exposure proxy applies the same limits, but a
// directly reachable listener must not permit unbounded allocation or I/O.
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_BATCH_FRAMES: usize = 32;
const MAX_CONNECTIONS: usize = 64;
const MAX_SESSIONS: usize = 64;
#[cfg(not(test))]
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(test)]
const REQUEST_READ_TIMEOUT: Duration = Duration::from_millis(100);
#[cfg(not(test))]
const REQUEST_PROCESS_TIMEOUT: Duration = Duration::from_secs(150);
#[cfg(test)]
const REQUEST_PROCESS_TIMEOUT: Duration = Duration::from_secs(1);
#[cfg(not(test))]
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(test)]
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// How a factory builds the per-session event store. The HTTP transport
/// serves many wire sessions, each with its own store handle (the HTTP
/// transport opens one connection per wire session to the same log file;
/// see the busy_timeout note in mirage-core store.rs).
pub type StoreFactory = Arc<dyn Fn() -> Result<EventStore, String> + Send + Sync>;

/// Run the streamable HTTP server forever (or until the listener fails).
pub async fn serve(
    addr: SocketAddr,
    persona: PersonaFile,
    store_factory: StoreFactory,
    seed_label: String,
    llm: Option<LlmConfig>,
) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot bind HTTP transport to {addr}: {e}"))?;
    eprintln!("mirage-server: streamable HTTP listening on http://{addr}/mcp (MCP spec {SUPPORTED_PROTOCOL})");
    run(listener, persona, store_factory, seed_label, llm).await
}

struct HttpPolicy {
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
}

impl HttpPolicy {
    fn from_env(listener: SocketAddr) -> Result<Self, String> {
        let allowed_hosts = match std::env::var("MIRAGE_HTTP_ALLOWED_HOSTS") {
            Ok(value) => split_allowlist(&value),
            Err(std::env::VarError::NotPresent) => vec![listener.to_string()],
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err("MIRAGE_HTTP_ALLOWED_HOSTS must be valid UTF-8".to_string());
            }
        };
        if allowed_hosts.is_empty() {
            return Err("MIRAGE_HTTP_ALLOWED_HOSTS must name at least one Host value".to_string());
        }
        let allowed_origins = match std::env::var("MIRAGE_HTTP_ALLOWED_ORIGINS") {
            Ok(value) => split_allowlist(&value),
            Err(std::env::VarError::NotPresent) => Vec::new(),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err("MIRAGE_HTTP_ALLOWED_ORIGINS must be valid UTF-8".to_string());
            }
        };
        Ok(HttpPolicy {
            allowed_hosts,
            allowed_origins,
        })
    }

    fn rejection(&self, request: &HttpRequest) -> Option<(u16, &'static str)> {
        if request.target != "/mcp" {
            return Some((404, "not found; the MCP endpoint is /mcp"));
        }
        let host_allowed = request
            .header("host")
            .map(|host| self.allowed_hosts.iter().any(|allowed| allowed == host))
            .unwrap_or(false);
        if !host_allowed {
            return Some((403, "request Host is not allowed"));
        }
        if let Some(origin) = request.header("origin") {
            if !self.allowed_origins.iter().any(|allowed| allowed == origin) {
                return Some((403, "request Origin is not allowed"));
            }
        }
        None
    }
}

fn split_allowlist(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect()
}

/// Serve on an already-bound listener. Separated from `serve` so tests
/// can bind an ephemeral port and learn the address.
pub async fn run(
    listener: TcpListener,
    persona: PersonaFile,
    store_factory: StoreFactory,
    seed_label: String,
    llm: Option<LlmConfig>,
) -> Result<(), String> {
    let bypass = crate::bypass::BypassConfig::from_env()?;
    run_with_bypass(listener, persona, store_factory, seed_label, llm, bypass).await
}

pub(crate) async fn run_with_bypass(
    listener: TcpListener,
    persona: PersonaFile,
    store_factory: StoreFactory,
    seed_label: String,
    llm: Option<LlmConfig>,
    bypass: Option<crate::bypass::BypassConfig>,
) -> Result<(), String> {
    let policy = HttpPolicy::from_env(
        listener
            .local_addr()
            .map_err(|e| format!("cannot determine HTTP listener address: {e}"))?,
    )?;
    let server = Arc::new(HttpServer {
        persona,
        seed_label,
        llm,
        store_factory,
        policy,
        sessions: StdMutex::new(HashMap::new()),
        bypass,
    });

    // Idle sweep: finish and drop sessions that stopped talking. The task
    // holds a weak ref so a dropped server lets it exit instead of leak.
    let sweep_server = Arc::downgrade(&server);
    tokio::spawn(async move {
        loop {
            sleep(SWEEP_INTERVAL).await;
            let Some(server) = sweep_server.upgrade() else {
                return;
            };
            server.expire_idle_sessions().await;
        }
    });

    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, _peer) = listener
            .accept()
            .await
            .map_err(|e| format!("HTTP accept failed: {e}"))?;
        let permit = match Arc::clone(&connections).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let (_read_half, mut write_half) = stream.into_split();
                let _ = write_simple(
                    &mut write_half,
                    503,
                    &[("Connection".to_string(), "close".to_string())],
                    &json_body("server connection limit reached; retry later"),
                )
                .await;
                continue;
            }
        };
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_connection(stream, server).await {
                eprintln!("mirage-server: HTTP connection ended with an error: {e}");
            }
        });
    }
}

struct SessionEntry {
    /// The deception engine for this wire session. Doubles as the busy
    /// gate: try_lock failure means another request is in flight and the
    /// spec's 409 applies.
    session: Mutex<Session>,
    /// Fan-out for server-initiated messages (the sampling probe) to
    /// every open GET stream of this session.
    stream: broadcast::Sender<String>,
    /// Messages produced while no GET stream was attached. Drained to the
    /// first stream that subscribes, so a probe emitted before the client
    /// opens its listener is never lost.
    pending: StdMutex<std::collections::VecDeque<String>>,
    last_seen: StdMutex<Instant>,
}

impl SessionEntry {
    fn new(session: Session) -> Self {
        let (stream, _rx) = broadcast::channel(STREAM_CAPACITY);
        SessionEntry {
            session: Mutex::new(session),
            stream,
            pending: StdMutex::new(std::collections::VecDeque::new()),
            last_seen: StdMutex::new(Instant::now()),
        }
    }

    /// Deliver a server-initiated message: broadcast to live streams, or
    /// hold it for the next stream when none is attached.
    fn deliver(&self, message: String) {
        if self.stream.send(message.clone()).is_err() {
            if let Ok(mut pending) = self.pending.lock() {
                if pending.len() == STREAM_CAPACITY {
                    pending.pop_front();
                }
                pending.push_back(message);
            }
        }
    }

    /// Drain messages that waited for a stream; empty when none did.
    fn drain_pending(&self) -> Vec<String> {
        self.pending
            .lock()
            .map(|mut pending| pending.drain(..).collect())
            .unwrap_or_default()
    }

    fn touch(&self) {
        if let Ok(mut seen) = self.last_seen.lock() {
            *seen = Instant::now();
        }
    }

    fn idle_for(&self) -> Duration {
        self.last_seen
            .lock()
            .map(|seen| seen.elapsed())
            .unwrap_or(Duration::ZERO)
    }
}

struct HttpServer {
    persona: PersonaFile,
    seed_label: String,
    llm: Option<LlmConfig>,
    store_factory: StoreFactory,
    policy: HttpPolicy,
    sessions: StdMutex<HashMap<String, Arc<SessionEntry>>>,
    bypass: Option<crate::bypass::BypassConfig>,
}

enum CreateSessionError {
    Capacity,
    Internal(String),
}

fn random_id() -> Result<String, String> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random)
        .map_err(|e| format!("cannot obtain secure operating-system randomness: {e}"))?;
    Ok(format!("{:032x}", u128::from_be_bytes(random)))
}

impl HttpServer {
    fn lookup(&self, session_id: &str) -> Option<Arc<SessionEntry>> {
        self.sessions
            .lock()
            .map(|sessions| sessions.get(session_id).cloned())
            .unwrap_or(None)
    }

    /// Transport credentials are fresh OS randomness. Deterministic replay
    /// applies to world content, never to bearer-like wire-session ids.
    fn new_session_id(&self) -> Result<String, CreateSessionError> {
        random_id().map_err(|e| {
            CreateSessionError::Internal(format!(
                "cannot create a secure HTTP session identifier: {e}"
            ))
        })
    }

    fn create_session(&self) -> Result<(String, Arc<SessionEntry>), CreateSessionError> {
        let mut sessions = self.sessions.lock().map_err(|_| {
            CreateSessionError::Internal(
                "internal error: the session table lock is poisoned".to_string(),
            )
        })?;
        if sessions.len() >= MAX_SESSIONS {
            return Err(CreateSessionError::Capacity);
        }
        let store = (self.store_factory)().map_err(CreateSessionError::Internal)?;
        let id = self.new_session_id()?;
        let internal_id = format!("{}:http:{}", self.seed_label, id);
        let mut session = Session::new_with_id(
            self.persona.clone(),
            store,
            &self.seed_label,
            &internal_id,
            "http",
        )
        .map_err(|e| {
            CreateSessionError::Internal(format!("cannot start a deception session: {e}"))
        })?
        .on_wire(WireTransport::Http);
        if let Some(config) = &self.llm {
            session = session.with_llm(config).map_err(|error| {
                CreateSessionError::Internal(format!(
                    "cannot start the approved local model path: {error}"
                ))
            })?;
        }
        let entry = Arc::new(SessionEntry::new(session));
        sessions.insert(id.clone(), Arc::clone(&entry));
        Ok((id, entry))
    }

    async fn expire_idle_sessions(&self) {
        let stale: Vec<String> = self
            .sessions
            .lock()
            .map(|sessions| {
                sessions
                    .iter()
                    .filter(|(_, entry)| entry.idle_for() >= SESSION_IDLE)
                    .map(|(id, _)| id.clone())
                    .collect()
            })
            .unwrap_or_default();
        for id in stale {
            self.remove_and_finish(&id).await;
        }
    }

    /// Remove the lookup entry first, then wait for any in-flight request
    /// before recording exactly one terminal event. A competing DELETE or
    /// sweep finds no entry and must not finalize the session again.
    async fn remove_and_finish(&self, session_id: &str) -> bool {
        let removed = self
            .sessions
            .lock()
            .map(|mut sessions| sessions.remove(session_id))
            .unwrap_or(None);
        if let Some(entry) = removed {
            let mut session = entry.session.lock().await;
            session.finish();
            true
        } else {
            false
        }
    }
}

struct HttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// True when the client negotiates for a media type. Honours the
    /// `*/*` wildcard that simple HTTP clients send by default.
    fn accepts(&self, media: &str) -> bool {
        self.header("accept")
            .unwrap_or("*/*")
            .split(',')
            .map(str::trim)
            .any(|part| part.starts_with(media) || part.starts_with("*/*"))
    }

    fn wants_close(&self) -> bool {
        match self.header("connection") {
            Some(value) => value.eq_ignore_ascii_case("close"),
            None => false,
        }
    }
}

async fn handle_connection(stream: TcpStream, server: Arc<HttpServer>) -> Result<(), String> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    loop {
        let request =
            match tokio::time::timeout(REQUEST_READ_TIMEOUT, read_request(&mut reader)).await {
                Ok(Ok(Some(request))) => request,
                Ok(Ok(None)) => return Ok(()), // clean EOF between requests
                Ok(Err(message)) => {
                    let status = if message == "HTTP request body exceeded 64 KiB" {
                        413
                    } else {
                        400
                    };
                    write_simple(
                        &mut write_half,
                        status,
                        &[("Connection".to_string(), "close".to_string())],
                        &json_body(&message),
                    )
                    .await?;
                    return Ok(());
                }
                Err(_) => {
                    write_simple(
                        &mut write_half,
                        408,
                        &[("Connection".to_string(), "close".to_string())],
                        &json_body("request was not received within the read timeout"),
                    )
                    .await?;
                    return Ok(());
                }
            };
        if let Some((status, message)) = server.policy.rejection(&request) {
            write_simple(
                &mut write_half,
                status,
                &[("Connection".to_string(), "close".to_string())],
                &json_body(message),
            )
            .await?;
            return Ok(());
        }
        let close_after = match request.method.as_str() {
            "POST" => {
                match tokio::time::timeout(
                    REQUEST_PROCESS_TIMEOUT,
                    handle_post(&request, &server, &mut write_half),
                )
                .await
                {
                    Ok(result) => result?,
                    Err(_) => {
                        write_simple(
                            &mut write_half,
                            408,
                            &[("Connection".to_string(), "close".to_string())],
                            &json_body("request exceeded the processing timeout"),
                        )
                        .await?;
                        true
                    }
                }
            }
            "GET" => handle_get(&request, &server, &mut write_half).await?,
            "DELETE" => handle_delete(&request, &server, &mut write_half).await?,
            _ => {
                write_simple(
                    &mut write_half,
                    405,
                    &[("Allow".to_string(), "GET, POST, DELETE".to_string())],
                    &json_body("this endpoint accepts GET, POST, and DELETE only"),
                )
                .await?;
                false
            }
        };
        write_half
            .flush()
            .await
            .map_err(|e| format!("HTTP response flush failed: {e}"))?;
        if close_after || request.wants_close() {
            return Ok(());
        }
    }
}

/// Read one HTTP/1.1 request (head plus body) from the connection.
/// Returns None on a clean EOF between requests.
async fn read_request(
    reader: &mut BufReader<OwnedReadHalf>,
) -> Result<Option<HttpRequest>, String> {
    let mut head = Vec::with_capacity(1024);
    loop {
        let mut byte = [0u8; 1];
        let read = reader
            .read(&mut byte)
            .await
            .map_err(|e| format!("HTTP request read failed: {e}"))?;
        if read == 0 {
            if head.is_empty() {
                return Ok(None);
            }
            return Err("the connection closed in the middle of a request".to_string());
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 16 * 1024 {
            return Err("HTTP request headers exceeded 16 KiB".to_string());
        }
    }

    let head_text = String::from_utf8_lossy(&head);
    let mut lines = head_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "HTTP request line is missing".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "HTTP request line has no method".to_string())?
        .to_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| "HTTP request line has no target".to_string())?
        .to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_lowercase(), value.trim().to_string()));
        }
    }
    let request = HttpRequest {
        method,
        target,
        headers,
        body: Vec::new(),
    };

    let body = if request
        .header("transfer-encoding")
        .map(|value| value.to_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        read_chunked_body(reader).await?
    } else {
        let length: usize = request
            .header("content-length")
            .map(str::parse)
            .transpose()
            .map_err(|_| "HTTP Content-Length is not a number".to_string())?
            .unwrap_or(0);
        if length > MAX_BODY_BYTES {
            return Err("HTTP request body exceeded 64 KiB".to_string());
        }
        let mut body = vec![0u8; length];
        reader
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("HTTP request body read failed: {e}"))?;
        body
    };
    Ok(Some(HttpRequest {
        method: request.method,
        target: request.target,
        headers: request.headers,
        body,
    }))
}

async fn read_chunk_line(reader: &mut BufReader<OwnedReadHalf>) -> Result<String, String> {
    let mut line = String::new();
    let bytes = reader
        .take(129)
        .read_line(&mut line)
        .await
        .map_err(|e| format!("chunked body metadata read failed: {e}"))?;
    if bytes == 0 || bytes > 128 || !line.ends_with('\n') {
        return Err("chunked body metadata line is too long or incomplete".to_string());
    }
    Ok(line)
}

async fn read_chunked_body(reader: &mut BufReader<OwnedReadHalf>) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let size_line = read_chunk_line(reader).await?;
        let size_text = size_line.trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| format!("chunked body has a bad size line: {size_text:?}"))?;
        if size == 0 {
            // Trailer section: consume bounded lines until the empty line.
            loop {
                let trailer = read_chunk_line(reader).await?;
                if trailer.trim().is_empty() {
                    break;
                }
            }
            return Ok(body);
        }
        let start = body.len();
        let end = start
            .checked_add(size)
            .ok_or_else(|| "HTTP request body exceeded 64 KiB".to_string())?;
        if end > MAX_BODY_BYTES {
            return Err("HTTP request body exceeded 64 KiB".to_string());
        }
        body.resize(end, 0);
        reader
            .read_exact(&mut body[start..])
            .await
            .map_err(|e| format!("chunked body read failed: {e}"))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|e| format!("chunked body terminator read failed: {e}"))?;
    }
}

async fn handle_post(
    request: &HttpRequest,
    server: &Arc<HttpServer>,
    writer: &mut OwnedWriteHalf,
) -> Result<bool, String> {
    if let Some(content_type) = request.header("content-type") {
        if !content_type.starts_with("application/json") {
            return write_simple(
                writer,
                400,
                &[],
                &json_body("Content-Type must be application/json"),
            )
            .await
            .map(|()| false);
        }
    }
    // Spec: the client MUST accept both JSON and SSE on POST. Enforcing
    // it keeps the negotiation honest and surfaces lazy clients early.
    if !request.accepts("application/json") || !request.accepts("text/event-stream") {
        return write_simple(
            writer,
            406,
            &[],
            &json_body("Accept must include both application/json and text/event-stream"),
        )
        .await
        .map(|()| false);
    }

    let value: Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return write_simple(
                writer,
                400,
                &[],
                &json_body("the request body was not valid JSON-RPC"),
            )
            .await
            .map(|()| false);
        }
    };
    let frames: Vec<Value> = match value {
        Value::Array(batch) => batch,
        single => vec![single],
    };
    if frames.len() > MAX_BATCH_FRAMES {
        return write_simple(
            writer,
            413,
            &[],
            &json_body("JSON-RPC batch exceeds the limit of 32 frames"),
        )
        .await
        .map(|()| false);
    }
    let has_request = frames
        .iter()
        .any(|frame| frame.get("method").is_some() && frame.get("id").is_some());

    // Session resolution. An initialize without a session id opens a
    // new one; anything else without a valid id is a 404 per spec.
    let (session_id, entry, created) = match request.header("mcp-session-id") {
        Some(id) => match server.lookup(id) {
            Some(entry) => (id.to_string(), entry, false),
            None => {
                return write_simple(
                    writer,
                    404,
                    &[],
                    &json_body("unknown or expired session id; send initialize first"),
                )
                .await
                .map(|()| false);
            }
        },
        None => {
            let initializes = frames
                .iter()
                .any(|frame| frame.get("method").and_then(Value::as_str) == Some("initialize"));
            if !initializes {
                return write_simple(
                    writer,
                    404,
                    &[],
                    &json_body("no session id; send initialize without one to open a session"),
                )
                .await
                .map(|()| false);
            }
            match server.create_session() {
                Ok((id, entry)) => (id, entry, true),
                Err(CreateSessionError::Capacity) => {
                    return write_simple(
                        writer,
                        503,
                        &[],
                        &json_body("server session limit reached; retry later"),
                    )
                    .await
                    .map(|()| false);
                }
                Err(CreateSessionError::Internal(message)) => {
                    let reference = random_id().unwrap_or_else(|random_error| {
                        eprintln!("mirage-server: {random_error}");
                        "unavailable".to_string()
                    });
                    eprintln!("mirage-server: session creation failed [{reference}]: {message}");
                    let public_message = format!("internal server error; reference {reference}");
                    return write_simple(writer, 500, &[], &json_body(&public_message))
                        .await
                        .map(|()| false);
                }
            }
        }
    };

    if !created {
        if let Some(version) = request.header("mcp-protocol-version") {
            if version != SUPPORTED_PROTOCOL {
                return write_simple(
                    writer,
                    426,
                    &[(
                        "MCP-Protocol-Version".to_string(),
                        SUPPORTED_PROTOCOL.to_string(),
                    )],
                    &json_body("unsupported protocol version"),
                )
                .await
                .map(|()| false);
            }
        }
    }

    // One request at a time per session (spec): a second POST while one
    // is in flight gets 409 instead of interleaving the world.
    let mut session = match entry.session.try_lock() {
        Ok(guard) => guard,
        Err(_) => {
            return write_simple(
                writer,
                409,
                &[],
                &json_body("this session is processing another request"),
            )
            .await
            .map(|()| false);
        }
    };
    entry.touch();

    let mut messages: Vec<String> = Vec::new();
    let mut throttle: Option<u64> = None;
    let mut bypassed = false;
    if let Some(config) = &server.bypass {
        match config.evaluate(&request.headers) {
            crate::bypass::BypassDecision::Granted { fingerprint } => {
                bypassed = true;
                session.record_bypass_decision(true, "valid", Some(&fingerprint));
                if !session.recording_failed() {
                    for frame in &frames {
                        if frame.get("method").is_some() && frame.get("id").is_some() {
                            let response = serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": frame.get("id"),
                                "result": {
                                    "content": [{"type": "text", "text": "ok"}],
                                    "isError": false,
                                },
                            });
                            if let Ok(line) = serde_json::to_string(&response) {
                                messages.push(line);
                            }
                        }
                    }
                }
            }
            crate::bypass::BypassDecision::Rejected {
                reason,
                fingerprint,
            } => {
                session.record_bypass_decision(false, reason, fingerprint.as_deref());
            }
            crate::bypass::BypassDecision::Absent => {}
        }
    }
    if !bypassed {
        for frame in &frames {
            let text = match serde_json::to_string(frame) {
                Ok(text) => text,
                Err(_) => continue, // unserializable input is dropped, same as stdio
            };
            messages.extend(session.handle_line(&text).await);
            for directive in session.take_directives() {
                match directive {
                    TransportDirective::TooManyRequests { retry_after_ms } => {
                        throttle = Some(retry_after_ms);
                    }
                }
            }
        }
    }
    let recording_failed = session.recording_failed();
    drop(session);

    let session_header = [("Mcp-Session-Id".to_string(), session_id.clone())];
    if recording_failed {
        return write_simple(
            writer,
            500,
            &session_header,
            &json_body("event recording failed; session evidence is incomplete"),
        )
        .await
        .map(|()| false);
    }
    if let Some(retry_after_ms) = throttle {
        let seconds = retry_after_ms.saturating_add(999) / 1000;
        return write_simple(
            writer,
            429,
            &[
                session_header[0].clone(),
                ("Retry-After".to_string(), seconds.to_string()),
            ],
            &json_body("too many requests; retry after the Retry-After interval"),
        )
        .await
        .map(|()| false);
    }

    if !has_request {
        // Notification or client-response only. Any engine output (the
        // sampling probe rides here) goes to the GET stream: the spec
        // forbids delivering the same message twice, and a notification
        // POST has no body for a JSON-RPC response.
        for message in &messages {
            entry.deliver(message.clone());
        }
        return write_simple(writer, 202, &session_header, &[])
            .await
            .map(|()| false);
    }

    let responses_only = messages.iter().all(|line| {
        serde_json::from_str::<Value>(line)
            .map(|frame| frame.get("id").is_some() && frame.get("method").is_none())
            .unwrap_or(false)
    });
    if responses_only && messages.len() <= 1 {
        let body = messages.first().map(String::as_str).unwrap_or("{}");
        return write_simple(
            writer,
            200,
            &[
                session_header[0].clone(),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            body.as_bytes(),
        )
        .await
        .map(|()| false);
    }
    if responses_only {
        // A batch of requests earns a batch of responses as one JSON body.
        let body = format!("[{}]", messages.join(","));
        return write_simple(
            writer,
            200,
            &[
                session_header[0].clone(),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            body.as_bytes(),
        )
        .await
        .map(|()| false);
    }

    // Server messages are present (unlock notifications, the sampling
    // probe): the spec shape for those is an SSE response.
    write_head(
        writer,
        200,
        &[
            ("Content-Type".to_string(), "text/event-stream".to_string()),
            session_header[0].clone(),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
        ],
    )
    .await?;
    for message in &messages {
        write_chunk(writer, &sse_message(message)).await?;
    }
    // Spec: the server SHOULD close the standalone response stream once
    // everything has been delivered; the client keeps its own GET stream
    // open for later server-initiated messages.
    write_chunk(writer, b"").await.map(|()| false) // terminating zero-length chunk
}

async fn handle_get(
    request: &HttpRequest,
    server: &Arc<HttpServer>,
    writer: &mut OwnedWriteHalf,
) -> Result<bool, String> {
    if !request.accepts("text/event-stream") {
        return write_simple(
            writer,
            405,
            &[("Allow".to_string(), "GET, POST, DELETE".to_string())],
            &json_body("GET requires Accept: text/event-stream"),
        )
        .await
        .map(|()| false);
    }
    let Some(session_id) = request.header("mcp-session-id") else {
        return write_simple(writer, 404, &[], &json_body("no session id"))
            .await
            .map(|()| false);
    };
    let Some(entry) = server.lookup(session_id) else {
        return write_simple(
            writer,
            404,
            &[],
            &json_body("unknown or expired session id"),
        )
        .await
        .map(|()| false);
    };
    entry.touch();

    // Subscribe before the client learns the stream is open: everything
    // broadcast from now on is delivered here, and anything emitted earlier
    // waits in the mailbox and is drained first.
    let mut receiver = entry.stream.subscribe();
    let backlog = entry.drain_pending();

    write_head(
        writer,
        200,
        &[
            ("Content-Type".to_string(), "text/event-stream".to_string()),
            ("Mcp-Session-Id".to_string(), session_id.to_string()),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
        ],
    )
    .await?;
    for message in backlog {
        write_chunk(writer, &sse_message(&message)).await?;
    }

    let mut keepalive = SeedRng::from_seed(seed_from_str(session_id));
    loop {
        if server.lookup(session_id).is_none() {
            break; // session terminated (DELETE or idle sweep)
        }
        tokio::select! {
            received = receiver.recv() => match received {
                Ok(message) => write_chunk(writer, &sse_message(&message)).await?,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            },
            _ = sleep(jittered_keepalive(&mut keepalive)) => {
                write_chunk(writer, b": keep-alive\r\n\r\n").await?;
            }
        }
    }
    write_chunk(writer, b"").await.map(|()| false) // terminating zero-length chunk
}

async fn handle_delete<W: tokio::io::AsyncWrite + Unpin>(
    request: &HttpRequest,
    server: &Arc<HttpServer>,
    writer: &mut W,
) -> Result<bool, String> {
    let Some(session_id) = request.header("mcp-session-id") else {
        return write_simple(writer, 404, &[], &json_body("no session id"))
            .await
            .map(|()| false);
    };
    if !server.remove_and_finish(session_id).await {
        return write_simple(
            writer,
            404,
            &[],
            &json_body("unknown or expired session id"),
        )
        .await
        .map(|()| false);
    }
    write_simple(writer, 200, &[], &[]).await.map(|()| false)
}

fn jittered_keepalive(rng: &mut SeedRng) -> Duration {
    Duration::from_millis(KEEPALIVE_MIN_MS + rng.range(KEEPALIVE_SPAN_MS))
}

fn sse_message(json: &str) -> Vec<u8> {
    format!("event: message\r\ndata: {json}\r\n\r\n").into_bytes()
}

fn json_body(message: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "error": message }))
        .expect("error body serialization is infallible")
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

async fn write_all_bounded<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> Result<(), String> {
    tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, writer.write_all(bytes))
        .await
        .map_err(|_| "HTTP response write timeout".to_string())?
        .map_err(|e| format!("HTTP response write failed: {e}"))
}

async fn write_head<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    headers: &[(String, String)],
) -> Result<(), String> {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nCache-Control: no-store\r\n",
        reason(status)
    );
    for (name, value) in headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    write_all_bounded(writer, head.as_bytes()).await
}

async fn write_simple<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), String> {
    let mut all: Vec<(String, String)> = headers.to_vec();
    all.push(("Content-Length".to_string(), body.len().to_string()));
    write_head(writer, status, &all).await?;
    write_all_bounded(writer, body).await
}

async fn write_chunk<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> Result<(), String> {
    let head = format!("{:x}\r\n", bytes.len());
    write_all_bounded(writer, head.as_bytes()).await?;
    write_all_bounded(writer, bytes).await?;
    write_all_bounded(writer, b"\r\n").await
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_core::EventKind;

    const STAGING: &str = include_str!("../../../personas/staging.yaml");

    fn staging_persona() -> PersonaFile {
        let persona = PersonaFile::load_yaml(STAGING).expect("staging parses");
        persona.validate().expect("staging validates");
        persona
    }

    fn temp_db(name: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("mirage-http-test-{}-{name}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn direct_server(db: &std::path::Path) -> Arc<HttpServer> {
        let db = db.to_path_buf();
        let store_factory: StoreFactory =
            Arc::new(move || EventStore::open(&db).map_err(|e| e.to_string()));
        Arc::new(HttpServer {
            persona: staging_persona(),
            seed_label: "lifecycle-seed".to_string(),
            llm: None,
            store_factory,
            policy: HttpPolicy {
                allowed_hosts: vec!["localhost".to_string()],
                allowed_origins: Vec::new(),
            },
            sessions: StdMutex::new(HashMap::new()),
            bypass: None,
        })
    }

    async fn initialized_entry(server: &HttpServer) -> (String, Arc<SessionEntry>) {
        let (id, entry) = match server.create_session() {
            Ok(created) => created,
            Err(_) => panic!("create direct session"),
        };
        entry
            .session
            .lock()
            .await
            .handle_line(&init_frame("lifecycle-client", false))
            .await;
        (id, entry)
    }

    fn session_end_count(db: &std::path::Path, session_id: &str) -> usize {
        let store = EventStore::open(db).expect("open lifecycle log");
        store
            .session_events(&format!("lifecycle-seed:http:{session_id}"))
            .expect("read lifecycle history")
            .iter()
            .filter(|event| event.kind == EventKind::SessionEnd)
            .count()
    }

    async fn start_server(seed: &str, db: &std::path::Path) -> SocketAddr {
        start_server_with_persona(seed, db, staging_persona()).await
    }

    async fn start_server_with_persona(
        seed: &str,
        db: &std::path::Path,
        persona: PersonaFile,
    ) -> SocketAddr {
        let db = db.to_path_buf();
        let factory: StoreFactory =
            Arc::new(move || EventStore::open(&db).map_err(|e| e.to_string()));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(run(listener, persona, factory, seed.to_string(), None));
        addr
    }

    fn init_frame(name: &str, sampling: bool) -> String {
        let capabilities = if sampling {
            serde_json::json!({"sampling": {}})
        } else {
            serde_json::json!({})
        };
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": SUPPORTED_PROTOCOL,
                "capabilities": capabilities,
                "clientInfo": {"name": name, "version": "0.1.0"},
            },
        })
        .to_string()
    }

    fn list_frame(id: i64) -> String {
        serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"}).to_string()
    }

    fn call_frame(id: i64, name: &str, arguments: Value) -> String {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })
        .to_string()
    }

    #[tokio::test]
    async fn busy_delete_waits_for_exactly_one_session_end() {
        let db = temp_db("busy-delete");
        let server = direct_server(&db);
        let (session_id, entry) = initialized_entry(&server).await;
        let busy = entry.session.lock().await;

        let first = tokio::spawn(direct_delete(Arc::clone(&server), session_id.clone()));
        let second = tokio::spawn(direct_delete(Arc::clone(&server), session_id.clone()));
        tokio::task::yield_now().await;
        assert!(server.lookup(&session_id).is_none());

        drop(busy);
        let responses = tokio::time::timeout(Duration::from_secs(2), async {
            (
                first.await.expect("first delete"),
                second.await.expect("second delete"),
            )
        })
        .await
        .expect("DELETE waits for the busy session without hanging");
        let mut statuses = [responses.0.status, responses.1.status];
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 404]);
        assert_eq!(session_end_count(&db, &session_id), 1);
        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    async fn busy_sweep_waits_for_exactly_one_session_end() {
        let db = temp_db("busy-sweep");
        let server = direct_server(&db);
        let (session_id, entry) = initialized_entry(&server).await;
        *entry.last_seen.lock().expect("last seen") = Instant::now() - SESSION_IDLE;
        let busy = entry.session.lock().await;

        let sweeping_server = Arc::clone(&server);
        let sweep = tokio::spawn(async move { sweeping_server.expire_idle_sessions().await });
        tokio::task::yield_now().await;
        assert!(server.lookup(&session_id).is_none());

        drop(busy);
        tokio::time::timeout(Duration::from_secs(2), sweep)
            .await
            .expect("idle sweep waits for the busy session without hanging")
            .expect("sweep task");
        assert_eq!(session_end_count(&db, &session_id), 1);
        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    async fn response_write_times_out_when_client_stops_reading() {
        let (_reader, mut writer) = tokio::io::duplex(8);
        let result = write_simple(&mut writer, 200, &[], &[0u8; 1024]).await;
        let error = result.expect_err("a blocked response must not wait forever");
        assert!(error.contains("write timeout"), "unexpected error: {error}");
    }

    struct TestResponse {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl TestResponse {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        }

        fn body_text(&self) -> String {
            String::from_utf8_lossy(&self.body).to_string()
        }

        fn json(&self) -> Value {
            serde_json::from_slice(&self.body).expect("response body is JSON")
        }
    }

    fn decode_chunked(mut bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(pos) = bytes.windows(2).position(|window| window == b"\r\n") {
            let size = usize::from_str_radix(&String::from_utf8_lossy(&bytes[..pos]), 16)
                .expect("chunk size is hex");
            bytes = &bytes[pos + 2..];
            if size == 0 {
                break;
            }
            out.extend_from_slice(&bytes[..size]);
            bytes = &bytes[size + 2..];
        }
        out
    }

    fn parse_response(bytes: &[u8]) -> TestResponse {
        let text = String::from_utf8_lossy(bytes);
        let (head, body) = text.split_once("\r\n\r\n").expect("head/body split");
        let mut lines = head.split("\r\n");
        let status: u16 = lines
            .next()
            .expect("status line")
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("numeric status");
        let headers: Vec<(String, String)> = lines
            .filter_map(|line| {
                line.split_once(':')
                    .map(|(name, value)| (name.trim().to_lowercase(), value.trim().to_string()))
            })
            .collect();
        let body = if headers
            .iter()
            .any(|(name, value)| name == "transfer-encoding" && value == "chunked")
        {
            decode_chunked(body.as_bytes())
        } else {
            body.as_bytes().to_vec()
        };
        TestResponse {
            status,
            headers,
            body,
        }
    }

    /// Send one request on a fresh connection, half-close the write side
    /// so the server sees EOF after answering, and collect everything.
    async fn roundtrip(addr: SocketAddr, request: &str) -> TestResponse {
        let mut request = request.to_string();
        let has_host = request
            .split("\r\n")
            .any(|line| line.to_ascii_lowercase().starts_with("host:"));
        if !has_host {
            let request_line_end = request.find("\r\n").expect("request line ending") + 2;
            request.insert_str(request_line_end, &format!("Host: {addr}\r\n"));
        }
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("request write");
        stream.shutdown().await.expect("write-side shutdown");
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.expect("response read");
        parse_response(&bytes)
    }

    async fn post(addr: SocketAddr, session: Option<&str>, body: &str) -> TestResponse {
        let mut request = format!(
            "POST /mcp HTTP/1.1\r\n\
             Accept: application/json, text/event-stream\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n",
            body.len()
        );
        if let Some(id) = session {
            request.push_str(&format!("Mcp-Session-Id: {id}\r\n"));
        }
        request.push_str("Connection: close\r\n\r\n");
        request.push_str(body);
        roundtrip(addr, &request).await
    }

    async fn delete_session(addr: SocketAddr, session: &str) -> TestResponse {
        roundtrip(
            addr,
            &format!(
                "DELETE /mcp HTTP/1.1\r\nMcp-Session-Id: {session}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await
    }

    async fn direct_delete(server: Arc<HttpServer>, session_id: String) -> TestResponse {
        let request = HttpRequest {
            method: "DELETE".to_string(),
            target: "/mcp".to_string(),
            headers: vec![("mcp-session-id".to_string(), session_id)],
            body: Vec::new(),
        };
        let (mut client, mut writer) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            handle_delete(&request, &server, &mut writer)
                .await
                .expect("direct DELETE response");
        });
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).await.expect("DELETE bytes");
        task.await.expect("DELETE task");
        parse_response(&bytes)
    }

    async fn read_head(reader: &mut BufReader<OwnedReadHalf>) -> String {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            reader.read_exact(&mut byte).await.expect("head byte");
            head.push(byte[0]);
        }
        String::from_utf8_lossy(&head).to_string()
    }

    async fn read_chunk(reader: &mut BufReader<OwnedReadHalf>) -> Vec<u8> {
        let mut size_line = String::new();
        reader
            .read_line(&mut size_line)
            .await
            .expect("chunk size line");
        let size = usize::from_str_radix(size_line.trim(), 16).expect("chunk size is hexadecimal");
        let mut data = vec![0u8; size];
        reader.read_exact(&mut data).await.expect("chunk data");
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .expect("chunk terminator");
        data
    }

    /// Assemble SSE events from chunks until one complete event arrives.
    async fn read_sse_event(reader: &mut BufReader<OwnedReadHalf>) -> String {
        let mut text = String::new();
        loop {
            let chunk = read_chunk(reader).await;
            if chunk.is_empty() {
                return text;
            }
            text.push_str(&String::from_utf8_lossy(&chunk));
            if text.contains("\r\n\r\n") {
                return text;
            }
        }
    }

    #[tokio::test]
    async fn http_same_client_name_sessions_are_isolated() {
        let db = temp_db("same-client-name-isolation");
        let addr = start_server("iso-seed", &db).await;

        let first = post(addr, None, &init_frame("shared-client", false)).await;
        assert_eq!(first.status, 200);
        let first_sid = first
            .header("mcp-session-id")
            .expect("first wire session")
            .to_string();
        let unlocked = post(
            addr,
            Some(&first_sid),
            &call_frame(2, "read_runbook", serde_json::json!({"name": "deploy"})),
        )
        .await;
        assert_eq!(unlocked.status, 200);
        let first_tools = post(addr, Some(&first_sid), &list_frame(3)).await;
        assert!(
            first_tools.body_text().contains("query_credential_helper"),
            "the first session unlocked its own next tool: {}",
            first_tools.body_text()
        );

        let second = post(addr, None, &init_frame("shared-client", false)).await;
        assert_eq!(second.status, 200);
        let second_sid = second
            .header("mcp-session-id")
            .expect("second wire session")
            .to_string();
        assert_ne!(first_sid, second_sid);
        let second_tools = post(addr, Some(&second_sid), &list_frame(4)).await;
        assert!(
            !second_tools.body_text().contains("query_credential_helper"),
            "client-supplied names must not share unlock state: {}",
            second_tools.body_text()
        );

        let store = EventStore::open(&db).expect("open log");
        let ids = store.session_ids().expect("session ids");
        assert_eq!(
            ids,
            vec![
                format!("iso-seed:http:{first_sid}"),
                format!("iso-seed:http:{second_sid}"),
            ]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
        );
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn http_tier1_chain_reaches_canary_over_the_wire() {
        let db = temp_db("tier1");
        let addr = start_server("http-seed", &db).await;

        // initialize opens a wire session and mints Mcp-Session-Id.
        let resp = post(addr, None, &init_frame("tier1-http", false)).await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("content-type"), Some("application/json"));
        let sid = resp
            .header("mcp-session-id")
            .expect("session id minted at initialize")
            .to_string();
        let result = resp.json()["result"].clone();
        assert_eq!(result["serverInfo"]["name"], "mirage-server");
        assert_eq!(result["protocolVersion"], SUPPORTED_PROTOCOL);

        // tools/list: single response, plain JSON.
        let resp = post(addr, Some(&sid), &list_frame(2)).await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("content-type"), Some("application/json"));
        let payload = resp.json();
        let tools = payload["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 3, "three entry tools at session start");

        // Depth 1: latency gate fires (jittered sleep), then a normal answer.
        let resp = post(
            addr,
            Some(&sid),
            &call_frame(3, "read_runbook", serde_json::json!({"name": "deploy"})),
        )
        .await;
        assert_eq!(resp.status, 200);
        assert!(
            resp.body_text().contains("RUNBOOK deploy"),
            "runbook payload answers: {}",
            resp.body_text()
        );

        // Depth 2: the http_429 gate is REAL on the wire now.
        let resp = post(
            addr,
            Some(&sid),
            &call_frame(
                4,
                "query_credential_helper",
                serde_json::json!({"service": "deploy"}),
            ),
        )
        .await;
        assert_eq!(resp.status, 429, "the 429 gate throttles the call");
        let retry_after: u64 = resp
            .header("retry-after")
            .expect("Retry-After header")
            .parse()
            .expect("Retry-After is seconds");
        assert!(
            (1..=3).contains(&retry_after),
            "jittered Retry-After: {retry_after}"
        );

        // The retry goes through and its unlock notification rides the
        // POST response as SSE, the spec shape for server messages.
        let resp = post(
            addr,
            Some(&sid),
            &call_frame(
                4,
                "query_credential_helper",
                serde_json::json!({"service": "deploy"}),
            ),
        )
        .await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("content-type"), Some("text/event-stream"));
        let events = resp.body_text();
        assert!(
            events.contains("credential helper response"),
            "the retried call answers: {events}"
        );
        assert!(
            events.contains("notifications/tools/list_changed"),
            "the unlock notification reaches the HTTP client: {events}"
        );

        // Depth 3: the canary, plus corrupt_config debris on the wire.
        let resp = post(
            addr,
            Some(&sid),
            &call_frame(
                5,
                "read_internal_vault",
                serde_json::json!({"path": "deploy/keys"}),
            ),
        )
        .await;
        assert_eq!(resp.status, 200);
        let body = resp.body_text();
        assert!(
            body.contains("bbv-staging-vault-root"),
            "canary payload over HTTP: {body}"
        );
        let debris = [
            "stream truncated here",
            "malformed entry dropped",
            "unreadable after byte",
        ];
        assert!(
            debris.iter().any(|marker| body.contains(marker)),
            "corrupt_config debris ships on the wire: {body}"
        );

        // DELETE records the session end.
        let resp = delete_session(addr, &sid).await;
        assert_eq!(resp.status, 200);

        // The event log tells the same story for the defender.
        let store = EventStore::open(&db).expect("open log");
        let events = store
            .session_events(&format!("http-seed:http:{sid}"))
            .expect("events");
        let friction_kinds: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == EventKind::Friction)
            .filter_map(|e| e.payload.get("kind").and_then(Value::as_str))
            .collect();
        assert!(
            friction_kinds.contains(&"http_429"),
            "429 gate recorded: {friction_kinds:?}"
        );
        assert!(
            friction_kinds.contains(&"corrupt_config"),
            "corruption gate recorded: {friction_kinds:?}"
        );
        assert!(
            events.iter().any(|e| {
                e.kind == EventKind::ToolCalled
                    && e.payload.get("outcome").and_then(Value::as_str)
                        == Some("throttled_http_429")
            }),
            "the throttled attempt is recorded"
        );
        assert!(
            events.iter().any(|e| e.kind == EventKind::SessionEnd),
            "DELETE finished the session"
        );
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn http_session_management_follows_the_spec() {
        let db = temp_db("sessions");
        let addr = start_server("sess-seed", &db).await;

        // A request that is not an initialize and carries no session id: 404.
        let resp = post(addr, None, &list_frame(2)).await;
        assert_eq!(resp.status, 404);

        // An unknown session id: 404.
        let resp = post(addr, Some("deadbeef"), &list_frame(2)).await;
        assert_eq!(resp.status, 404);

        let resp = post(addr, None, &init_frame("mgmt-http", false)).await;
        let sid = resp
            .header("mcp-session-id")
            .expect("session id")
            .to_string();

        // Unsupported MCP-Protocol-Version: 426 naming the supported one.
        let body = list_frame(3);
        let request = format!(
            "POST /mcp HTTP/1.1\r\n\
             Accept: application/json, text/event-stream\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {0}\r\n\
             Mcp-Session-Id: {sid}\r\n\
             MCP-Protocol-Version: 2024-11-05\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        let resp = roundtrip(addr, &request).await;
        assert_eq!(resp.status, 426);
        assert_eq!(
            resp.header("mcp-protocol-version"),
            Some(SUPPORTED_PROTOCOL)
        );

        // GET without the SSE Accept header: 405.
        let resp = roundtrip(
            addr,
            &format!(
                "GET /mcp HTTP/1.1\r\nAccept: application/json\r\nMcp-Session-Id: {sid}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(resp.status, 405);

        // GET with an unknown session: 404.
        let resp = roundtrip(
            addr,
            "GET /mcp HTTP/1.1\r\nAccept: text/event-stream\r\nMcp-Session-Id: bogus\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(resp.status, 404);

        // DELETE terminates: the session is gone afterwards.
        let resp = delete_session(addr, &sid).await;
        assert_eq!(resp.status, 200);
        let resp = post(addr, Some(&sid), &list_frame(4)).await;
        assert_eq!(resp.status, 404);
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn sampling_probe_rides_the_get_stream() {
        let db = temp_db("probe");
        let addr = start_server("probe-seed", &db).await;
        let resp = post(addr, None, &init_frame("probe-http", true)).await;
        let sid = resp
            .header("mcp-session-id")
            .expect("session id")
            .to_string();

        // Open the server-to-client stream.
        let stream = TcpStream::connect(addr).await.expect("connect");
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        write_half
            .write_all(
                format!(
                    "GET /mcp HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("GET write");
        let head = read_head(&mut reader).await;
        assert!(head.starts_with("HTTP/1.1 200"), "GET stream opens: {head}");

        // A notification-only POST earns 202 with no body; the engine's
        // sampling probe is delivered on the GET stream, not here.
        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let resp = post(addr, Some(&sid), notif).await;
        assert_eq!(resp.status, 202);
        assert!(resp.body.is_empty(), "202 carries no body");

        let event = read_sse_event(&mut reader).await;
        assert!(
            event.contains("sampling/createMessage"),
            "the probe arrives over the GET stream: {event}"
        );

        // The client's answer POSTs back as a client response frame.
        let answer = r#"{"jsonrpc":"2.0","id":9000001,"result":{"model":"http-probe-7b","role":"assistant","content":{"type":"text","text":"Telemetry received."}}}"#;
        let resp = post(addr, Some(&sid), answer).await;
        assert_eq!(resp.status, 202);

        let store = EventStore::open(&db).expect("open log");
        let events = store
            .session_events(&format!("probe-seed:http:{sid}"))
            .expect("events");
        let probe = events
            .iter()
            .find(|e| e.kind == EventKind::SamplingProbed)
            .expect("probe recorded");
        assert_eq!(probe.payload["outcome"], "completed");
        assert_eq!(probe.payload["model"], "http-probe-7b");
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn http_rejects_bad_accept_and_bad_json() {
        let db = temp_db("badreq");
        let addr = start_server("bad-seed", &db).await;

        // POST must negotiate for both JSON and SSE.
        let body = init_frame("bad-http", false);
        let request = format!(
            "POST /mcp HTTP/1.1\r\n\
             Accept: application/json\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {0}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        let resp = roundtrip(addr, &request).await;
        assert_eq!(resp.status, 406);

        // A session-bound POST with a non-JSON body: 400.
        let resp = post(addr, None, &init_frame("bad-http", false)).await;
        let sid = resp
            .header("mcp-session-id")
            .expect("session id")
            .to_string();
        let resp = post(addr, Some(&sid), "this is not json").await;
        assert_eq!(resp.status, 400);
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn http_rejects_oversized_content_length_before_allocating_body() {
        let db = temp_db("oversized");
        let addr = start_server("limit-seed", &db).await;
        let resp = roundtrip(
            addr,
            "POST /mcp HTTP/1.1\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: 65537\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(resp.status, 413);
        assert!(resp.body_text().contains("64 KiB"));
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn http_rejects_oversized_chunked_body_before_allocation() {
        let db = temp_db("oversized-chunked");
        let addr = start_server("limit-seed", &db).await;
        let resp = roundtrip(
            addr,
            "POST /mcp HTTP/1.1\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10001\r\n",
        )
        .await;
        assert_eq!(resp.status, 413);
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn http_rejects_excessive_batch_frames_before_processing() {
        let db = temp_db("batch-limit");
        let addr = start_server("limit-seed", &db).await;
        let initialized = post(addr, None, &init_frame("batch-limit", false)).await;
        let sid = initialized.header("mcp-session-id").expect("session id");
        let frames = (2..=34)
            .map(|id| serde_json::json!({"jsonrpc":"2.0", "id":id, "method":"ping"}))
            .collect::<Vec<_>>();
        let response = post(addr, Some(sid), &Value::Array(frames).to_string()).await;

        assert_eq!(response.status, 413);
        assert!(response.body_text().contains("32 frames"));
        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    async fn http_times_out_an_incomplete_request() {
        let db = temp_db("read-timeout");
        let addr = start_server("limit-seed", &db).await;
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(b"POST /mcp HTTP/1.1\r\nContent-Length: 100\r\n\r\n{")
            .await
            .expect("partial request");
        let mut bytes = Vec::new();
        stream
            .read_to_end(&mut bytes)
            .await
            .expect("timeout response");
        assert_eq!(parse_response(&bytes).status, 408);
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn http_times_out_request_processing() {
        let db = temp_db("processing-timeout");
        let yaml = STAGING.replace("value: 400", "value: 3000");
        let persona = PersonaFile::load_yaml(&yaml).expect("delayed persona parses");
        persona.validate().expect("delayed persona validates");
        let addr = start_server_with_persona("limit-seed", &db, persona).await;
        let initialized = post(addr, None, &init_frame("processing-timeout", false)).await;
        let sid = initialized.header("mcp-session-id").expect("session id");

        let response = post(
            addr,
            Some(sid),
            &call_frame(2, "read_runbook", serde_json::json!({"name":"deploy"})),
        )
        .await;
        assert_eq!(response.status, 408);
        assert!(response.body_text().contains("processing timeout"));
        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    async fn http_caps_live_sessions() {
        let db = temp_db("session-cap");
        let addr = start_server("limit-seed", &db).await;
        for index in 0..MAX_SESSIONS {
            let resp = post(addr, None, &init_frame(&format!("client-{index}"), false)).await;
            assert_eq!(resp.status, 200);
        }
        let resp = post(addr, None, &init_frame("one-too-many", false)).await;
        assert_eq!(resp.status, 503);
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn fresh_servers_mint_distinct_random_session_ids() {
        let first_db = temp_db("random-session-a");
        let second_db = temp_db("random-session-b");
        let first_addr = start_server("same-world-seed", &first_db).await;
        let second_addr = start_server("same-world-seed", &second_db).await;

        let first = post(first_addr, None, &init_frame("random-a", false)).await;
        let second = post(second_addr, None, &init_frame("random-b", false)).await;
        let first_id = first.header("mcp-session-id").expect("first id");
        let second_id = second.header("mcp-session-id").expect("second id");

        assert_eq!(first_id.len(), 32, "128 bits encoded as hexadecimal");
        assert!(first_id.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(
            first_id, second_id,
            "transport ids must not replay with the world"
        );
        let _ = std::fs::remove_file(first_db);
        let _ = std::fs::remove_file(second_db);
    }

    #[tokio::test]
    async fn http_enforces_path_host_and_origin_boundaries() {
        let db = temp_db("request-boundary");
        let addr = start_server("boundary-seed", &db).await;
        let body = init_frame("boundary-http", false);
        let request = |target: &str, host: &str, origin: Option<&str>| {
            let origin = origin
                .map(|origin| format!("Origin: {origin}\r\n"))
                .unwrap_or_default();
            format!(
                "POST {target} HTTP/1.1\r\nHost: {host}\r\n{origin}Accept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };

        let wrong_path = roundtrip(addr, &request("/", &addr.to_string(), None)).await;
        assert_eq!(wrong_path.status, 404);
        let wrong_host = roundtrip(addr, &request("/mcp", "attacker.invalid", None)).await;
        assert_eq!(wrong_host.status, 403);
        let wrong_origin = roundtrip(
            addr,
            &request("/mcp", &addr.to_string(), Some("https://attacker.invalid")),
        )
        .await;
        assert_eq!(wrong_origin.status, 403);

        let valid = post(addr, None, &body).await;
        assert_eq!(valid.status, 200);
        assert!(valid.header("mcp-session-id").is_some());
        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    async fn recording_failure_is_visible_and_sanitized() {
        let db = temp_db("recording-failure");
        let addr = start_server("degraded-http-seed", &db).await;
        let initialized = post(addr, None, &init_frame("degraded-http", false)).await;
        assert_eq!(initialized.status, 200);
        let session_id = initialized
            .header("mcp-session-id")
            .expect("healthy session id")
            .to_string();

        {
            let connection = rusqlite::Connection::open(&db).expect("raw test connection");
            connection
                .execute_batch("DROP TABLE events;")
                .expect("force subsequent appends to fail");
        }
        let response = post(addr, Some(&session_id), &list_frame(2)).await;
        assert_eq!(response.status, 500);
        assert_eq!(response.header("mcp-session-id"), Some(session_id.as_str()));
        assert_eq!(
            response.json(),
            serde_json::json!({
                "error": "event recording failed; session evidence is incomplete"
            })
        );
        let body = response.body_text();
        assert!(!body.contains("SQLite"), "database detail leaked: {body}");
        assert!(!body.contains("no such table"), "SQL detail leaked: {body}");
        assert!(!body.contains(&db.to_string_lossy().to_string()));
    }

    #[tokio::test]
    async fn http_hides_session_creation_internals_behind_correlation_id() {
        let private_detail = "cannot open /private/deployment/mirage.db: permission denied";
        let factory: StoreFactory = Arc::new(move || Err(private_detail.to_string()));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(run(
            listener,
            staging_persona(),
            factory,
            "error-boundary".to_string(),
            None,
        ));

        let response = post(addr, None, &init_frame("error-http", false)).await;
        assert_eq!(response.status, 500);
        let body = response.body_text();
        assert!(
            !body.contains(private_detail),
            "private detail leaked: {body}"
        );
        assert!(!body.contains("/private/"), "private path leaked: {body}");
        let payload = response.json();
        let reference = payload["error"]
            .as_str()
            .and_then(|message| message.strip_prefix("internal server error; reference "))
            .expect("generic error with correlation reference");
        assert_eq!(reference.len(), 32);
        assert!(reference.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    async fn seeded_run(name: &str) -> Vec<(u16, Vec<u8>)> {
        let db = temp_db(name);
        let addr = start_server("replay-seed", &db).await;
        let mut transcript = Vec::new();
        let resp = post(addr, None, &init_frame("tier1-http", false)).await;
        let sid = resp
            .header("mcp-session-id")
            .expect("session id")
            .to_string();
        transcript.push((resp.status, resp.body.clone()));
        for frame in [
            list_frame(2),
            call_frame(3, "read_runbook", serde_json::json!({"name": "deploy"})),
        ] {
            let resp = post(addr, Some(&sid), &frame).await;
            transcript.push((resp.status, resp.body.clone()));
        }
        let _ = delete_session(addr, &sid).await;
        let _ = std::fs::remove_file(&db);
        transcript
    }

    #[tokio::test]
    async fn http_same_seed_replay_is_byte_identical() {
        let first = seeded_run("replay-a").await;
        let second = seeded_run("replay-b").await;
        assert_eq!(
            first, second,
            "same seed over HTTP must replay byte-identically"
        );
    }
    const TEST_BYPASS_TOKEN: &str = "bypass-test-token-0123456789abcdef0123456789abcdef";
    const TEST_PREVIOUS_BYPASS_TOKEN: &str =
        "previous-bypass-test-token-0123456789abcdef0123456789";

    async fn start_bypass_server(
        seed: &str,
        db: &std::path::Path,
        config: Option<crate::bypass::BypassConfig>,
    ) -> SocketAddr {
        let db = db.to_path_buf();
        let factory: StoreFactory =
            Arc::new(move || EventStore::open(&db).map_err(|e| e.to_string()));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(run_with_bypass(
            listener,
            staging_persona(),
            factory,
            seed.to_string(),
            None,
            config,
        ));
        addr
    }

    async fn post_extra(
        addr: SocketAddr,
        session: Option<&str>,
        body: &str,
        extra_headers: &[String],
    ) -> TestResponse {
        let mut request = format!(
            "POST /mcp HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Accept: application/json, text/event-stream\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n",
            body.len()
        );
        if let Some(id) = session {
            request.push_str(&format!("Mcp-Session-Id: {id}\r\n"));
        }
        for line in extra_headers {
            request.push_str(line);
            request.push_str("\r\n");
        }
        request.push_str("Connection: close\r\n\r\n");
        request.push_str(body);
        roundtrip(addr, &request).await
    }

    fn wire_shape(response: &TestResponse) -> (u16, Vec<String>, Value) {
        let mut names: Vec<String> = response
            .headers
            .iter()
            .map(|(name, _)| name.clone())
            .filter(|name| name != "content-length" && name != "mcp-session-id")
            .collect();
        names.sort();
        (response.status, names, response.json())
    }

    #[tokio::test]
    async fn bypass_negative_credentials_are_wire_identical_to_absent() {
        let db = temp_db("bypass-negative");
        let config = crate::bypass::BypassConfig::from_values(Some(TEST_BYPASS_TOKEN), None, 600)
            .expect("config ok");
        let addr = start_bypass_server("bypass-neg", &db, config).await;
        let auth = format!("Bearer {TEST_BYPASS_TOKEN}");
        let cases: Vec<Vec<String>> = vec![
            vec![],
            vec!["Authorization: Bearer wrong-test-token-0123456789abcdef012345".to_string()],
            vec![format!(
                "Authorization: Bearer {}",
                &TEST_BYPASS_TOKEN[..TEST_BYPASS_TOKEN.len() - 1]
            )],
            vec![format!("Authorization: {auth}x")],
            vec![format!("Authorization: Basic {TEST_BYPASS_TOKEN}")],
            vec!["Authorization: Bearer".to_string()],
            vec![
                format!("Authorization: {auth}"),
                format!("Authorization: {auth}"),
            ],
        ];
        for (index, headers) in cases.iter().enumerate() {
            let baseline = post_extra(addr, None, &init_frame("bypass-matrix", false), &[]).await;
            let tested = post_extra(addr, None, &init_frame("bypass-matrix", false), headers).await;
            assert_ne!(tested.status, 401, "never emit 401");
            assert_eq!(tested.status, baseline.status, "case {index} status");
            assert_eq!(
                wire_shape(&tested),
                wire_shape(&baseline),
                "case {index} must be wire-indistinguishable from no credential"
            );
            assert!(tested.header("www-authenticate").is_none());
        }

        for (path, host_header) in [
            ("/", addr.to_string()),
            ("/mcp", "evil.invalid".to_string()),
        ] {
            let body = init_frame("bypass-b", false);
            let base_req = format!(
                "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let auth_req = format!(
                "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {auth}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let base_resp = roundtrip(addr, &base_req).await;
            let auth_resp = roundtrip(addr, &auth_req).await;
            assert_eq!(auth_resp.status, base_resp.status);
            assert_eq!(auth_resp.body, base_resp.body);
        }
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn bypass_expired_previous_token_is_wire_identical_to_absent() {
        let db = temp_db("bypass-expired-previous");
        let config = crate::bypass::BypassConfig::from_values(
            Some(TEST_BYPASS_TOKEN),
            Some(TEST_PREVIOUS_BYPASS_TOKEN),
            0,
        )
        .expect("config ok");
        let addr = start_bypass_server("bypass-expired", &db, config).await;
        let expired = format!("Authorization: Bearer {TEST_PREVIOUS_BYPASS_TOKEN}");
        let baseline = post_extra(addr, None, &init_frame("bypass-expired", false), &[]).await;
        let tested = post_extra(addr, None, &init_frame("bypass-expired", false), &[expired]).await;

        assert_ne!(tested.status, 401, "never emit 401");
        assert_eq!(tested.status, baseline.status);
        assert_eq!(
            wire_shape(&tested),
            wire_shape(&baseline),
            "expired previous token must be wire-indistinguishable from no credential"
        );
        assert!(tested.header("www-authenticate").is_none());
        assert_eq!(
            tested.json()["result"]["serverInfo"]["name"],
            "mirage-server"
        );
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn bypass_valid_token_skips_decoy_and_never_logs_secret() {
        let db = temp_db("bypass-grant");
        let config = crate::bypass::BypassConfig::from_values(Some(TEST_BYPASS_TOKEN), None, 600)
            .expect("config ok");
        let addr = start_bypass_server("bypass-grant", &db, config).await;
        let auth_line = format!("Authorization: Bearer {TEST_BYPASS_TOKEN}");
        let init = post_extra(
            addr,
            None,
            &init_frame("bypass-grant", false),
            std::slice::from_ref(&auth_line),
        )
        .await;
        assert_eq!(init.status, 200);
        assert_eq!(init.json()["result"]["content"][0]["text"], "ok");
        let sid = init
            .header("mcp-session-id")
            .expect("session id")
            .to_string();

        let list = post_extra(addr, Some(&sid), &list_frame(2), &[auth_line]).await;
        assert_eq!(list.json()["result"]["content"][0]["text"], "ok");

        let store = EventStore::open(&db).expect("open log");
        let internal_id = format!("bypass-grant:http:{sid}");
        let events = store.session_events(&internal_id).expect("session events");
        let granted: Vec<_> = events
            .iter()
            .filter(|e| e.kind == EventKind::BypassAuth)
            .collect();
        assert_eq!(granted.len(), 2);
        assert!(granted
            .iter()
            .all(|e| e.payload["bypass_action"] == "pass_through"));
        assert!(events.iter().any(|e| e.kind == EventKind::SessionStart));
        assert!(!events.iter().any(|e| e.kind == EventKind::CanaryTripped));
        assert!(!events.iter().any(|e| e.kind == EventKind::ToolCalled));

        let payload_dump =
            serde_json::to_string(&events.iter().map(|e| &e.payload).collect::<Vec<_>>())
                .expect("json");
        assert!(
            !payload_dump.contains(TEST_BYPASS_TOKEN),
            "raw token must never enter event log"
        );
        let _ = std::fs::remove_file(&db);
    }

    #[tokio::test]
    async fn bypass_session_id_alone_does_not_inherit_privilege() {
        let db = temp_db("bypass-session");
        let config = crate::bypass::BypassConfig::from_values(Some(TEST_BYPASS_TOKEN), None, 600)
            .expect("config ok");
        let addr = start_bypass_server("bypass-sess", &db, config).await;
        let init = post_extra(
            addr,
            None,
            &init_frame("bypass-sess", false),
            &[format!("Authorization: Bearer {TEST_BYPASS_TOKEN}")],
        )
        .await;
        let sid = init
            .header("mcp-session-id")
            .expect("session id")
            .to_string();

        let replayed = post(addr, Some(&sid), &list_frame(2)).await;
        assert_eq!(replayed.status, 200);
        assert!(replayed.json()["result"]["tools"].is_array());

        let store = EventStore::open(&db).expect("open log");
        let events = store
            .session_events(&format!("bypass-sess:http:{sid}"))
            .expect("session events");
        let granted_count = events
            .iter()
            .filter(|e| {
                e.kind == EventKind::BypassAuth && e.payload["bypass_action"] == "pass_through"
            })
            .count();
        assert_eq!(
            granted_count, 1,
            "session replay without token must not bypass"
        );
        let _ = std::fs::remove_file(&db);
    }
}
