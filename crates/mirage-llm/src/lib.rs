//! Local LLM integration (docs/CONCEPT.md section 5): the model is a
//! slot-filler, never the author of the world. The Ollama client talks
//! JSON-mode constrained generation to the configured endpoint
//! (default 127.0.0.1:11434), and every result is handed to the
//! coherence linter before it can reach an attacker.
//!
//! Failure philosophy: a local model that is unreachable, slow, or
//! rambling must degrade the mirage, never break it. Callers get a
//! plain-English `LlmError` and are expected to fall back to seeded
//! template variants.

mod endpoint;

use serde_json::Value;

/// A generation request: persona voice instructions plus the concrete
/// slots the model may fill. Anything outside the slots is the linter's
/// job to reject.
#[derive(Debug, Clone, PartialEq)]
pub struct GenerationRequest {
    /// Persona voice text, e.g. terse ops-log style.
    pub voice: String,
    /// Named slots the model must fill, e.g. {"hostname": ..., "error": ...}.
    pub slots: Vec<String>,
    /// World facts the model must not contradict.
    pub facts: Vec<mirage_core::Fact>,
}

/// A parsed, JSON-mode generation result.
#[derive(Debug, Clone, PartialEq)]
pub struct GenerationResult {
    pub filled: Value,
}

/// Errors from the local model, in plain English. Runtime failures are
/// recoverable by the caller; forbidden endpoint configuration is not.
#[derive(Debug)]
pub enum LlmError {
    /// The configured endpoint is outside the approved local boundary.
    ForbiddenEndpoint(String),
    /// The endpoint refused the connection or timed out.
    Unreachable(String),
    /// The endpoint answered, but not with parseable JSON in the window.
    BadResponse(String),
    /// The model's JSON did not fill every requested slot.
    Incomplete { missing: Vec<String> },
}

impl std::fmt::Display for LlmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LlmError::ForbiddenEndpoint(reason) => write!(
                f,
                "local model endpoint is outside the approved boundary: {reason}"
            ),
            LlmError::Unreachable(e) => {
                write!(f, "local model unreachable ({e}); is Ollama serving?")
            }
            LlmError::BadResponse(e) => write!(f, "local model returned unusable output: {e}"),
            LlmError::Incomplete { missing } => write!(
                f,
                "local model left slots unfilled: {}; using the seeded variant instead",
                missing.join(", ")
            ),
        }
    }
}

impl std::error::Error for LlmError {}

/// Validated model configuration shared by stdio and HTTP sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmConfig {
    pub endpoint: String,
    pub model: String,
    pub allowed_endpoint: Option<String>,
}

impl LlmConfig {
    pub fn new(
        endpoint: &str,
        model: &str,
        allowed_endpoint: Option<&str>,
    ) -> Result<Self, LlmError> {
        endpoint::approved_endpoint(endpoint, allowed_endpoint)?;
        Ok(Self {
            endpoint: endpoint.to_string(),
            model: model.to_string(),
            allowed_endpoint: allowed_endpoint.map(str::to_string),
        })
    }

    pub fn client(&self, timeout: std::time::Duration) -> Result<OllamaClient, LlmError> {
        OllamaClient::new_with_allowed_endpoint(
            &self.endpoint,
            &self.model,
            timeout,
            self.allowed_endpoint.as_deref(),
        )
    }
}

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

async fn read_json_bounded(mut response: reqwest::Response) -> Result<Value, LlmError> {
    if response
        .content_length()
        .map(|length| length > MAX_RESPONSE_BYTES as u64)
        .unwrap_or(false)
    {
        return Err(LlmError::BadResponse(
            "response body exceeds 1 MiB limit".to_string(),
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| LlmError::BadResponse(e.to_string()))?
    {
        let new_length = bytes.len().checked_add(chunk.len()).ok_or_else(|| {
            LlmError::BadResponse("response body exceeds 1 MiB limit".to_string())
        })?;
        if new_length > MAX_RESPONSE_BYTES {
            return Err(LlmError::BadResponse(
                "response body exceeds 1 MiB limit".to_string(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|e| LlmError::BadResponse(e.to_string()))
}

/// Async client for a local Ollama instance. Owns no connection pool
/// beyond reqwest's; one client per session is fine at this scale.
pub struct OllamaClient {
    http: reqwest::Client,
    endpoint: String,
    model: String,
    timeout: std::time::Duration,
}

impl OllamaClient {
    /// Build a client for a literal loopback Ollama base URL.
    pub fn new(
        endpoint: &str,
        model: &str,
        timeout: std::time::Duration,
    ) -> Result<Self, LlmError> {
        Self::new_with_allowed_endpoint(endpoint, model, timeout, None)
    }

    /// Build a client for loopback or one exact explicitly approved URL.
    pub fn new_with_allowed_endpoint(
        endpoint: &str,
        model: &str,
        timeout: std::time::Duration,
        allowed_endpoint: Option<&str>,
    ) -> Result<Self, LlmError> {
        let endpoint = endpoint::approved_endpoint(endpoint, allowed_endpoint)?;
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| {
                LlmError::Unreachable(format!("cannot construct local model client: {error}"))
            })?;
        Ok(OllamaClient {
            http,
            endpoint: endpoint.as_str().trim_end_matches('/').to_string(),
            model: model.to_string(),
            timeout,
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    /// Ask the model to fill the requested slots as JSON (Ollama
    /// `format: "json"` constrains output). Returns `LlmError` on any
    /// failure; never panics, never invents slots.
    pub async fn fill_slots(
        &self,
        request: &GenerationRequest,
    ) -> Result<GenerationResult, LlmError> {
        let prompt = build_prompt(request);
        let filled = self.generate_json_object(&prompt, &request.slots).await?;
        Ok(GenerationResult { filled })
    }

    /// General constrained-JSON generation: the caller supplies the
    /// full prompt and the slots the returned object must contain.
    /// Shared by slot-filling and the attacker harness's tool choice.
    pub async fn generate_json_object(
        &self,
        prompt: &str,
        slots: &[String],
    ) -> Result<Value, LlmError> {
        let body = serde_json::json!({
            "model": self.model,
            "prompt": prompt,
            "stream": false,
            "format": "json",
            "options": {"temperature": 0.7},
        });

        let response = self
            .http
            .post(format!("{}/api/generate", self.endpoint))
            .json(&body)
            .send()
            .await
            .map_err(|e| LlmError::Unreachable(e.to_string()))?;

        if !response.status().is_success() {
            return Err(LlmError::Unreachable(format!(
                "endpoint answered {}",
                response.status()
            )));
        }
        let payload: Value = read_json_bounded(response).await?;
        let text = payload
            .get("response")
            .and_then(Value::as_str)
            .ok_or_else(|| LlmError::BadResponse("no response field".to_string()))?;

        let filled: Value = serde_json::from_str(text)
            .map_err(|e| LlmError::BadResponse(format!("model output was not JSON: {e}")))?;
        let missing: Vec<String> = slots
            .iter()
            .filter(|s| filled.get(*s).is_none())
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(LlmError::Incomplete { missing });
        }
        Ok(filled)
    }

    /// Cheap liveness probe: lists models at the endpoint. Used by the
    /// harness before a run so a dead server fails fast with a clear
    /// reason instead of burning a turn.
    pub async fn is_serving(&self) -> Result<bool, LlmError> {
        let response = self
            .http
            .get(format!("{}/api/tags", self.endpoint))
            .send()
            .await
            .map_err(|e| LlmError::Unreachable(e.to_string()))?;
        if !response.status().is_success() {
            return Ok(false);
        }
        let payload: Value = read_json_bounded(response).await?;
        let present = payload
            .get("models")
            .and_then(Value::as_array)
            .map(|models| {
                models
                    .iter()
                    .any(|m| m.get("name").and_then(Value::as_str) == Some(self.model.as_str()))
            })
            .unwrap_or(false);
        Ok(present)
    }

    /// Paraphrase an ops-style text in the persona voice while keeping
    /// every hostname, token, and identifier exactly as written. The
    /// caller lints the result against world facts before admitting it.
    /// JSON mode keeps a 3B model on the rails; any parse or shape
    /// problem is a plain `LlmError`, never a panic.
    pub async fn rewrite(&self, voice: &str, original: &str) -> Result<String, LlmError> {
        let prompt = format!(
            "{voice}\n\nRewrite the following operations text in your own words. \
             Keep every hostname, token, credential, name, number, and path \
             exactly as written. Change only phrasing and sentence order. \
             Answer with a single JSON object of the shape \
             {{\"rewrite\": \"<the rewritten text>\"}} and nothing else.\n\n\
             TEXT:\n{original}"
        );
        let body = serde_json::json!({
            "model": self.model,
            "prompt": prompt,
            "stream": false,
            "format": "json",
            "options": {"temperature": 0.8},
        });
        let response = self
            .http
            .post(format!("{}/api/generate", self.endpoint))
            .json(&body)
            .send()
            .await
            .map_err(|e| LlmError::Unreachable(e.to_string()))?;
        if !response.status().is_success() {
            return Err(LlmError::Unreachable(format!(
                "endpoint answered {}",
                response.status()
            )));
        }
        let payload: Value = read_json_bounded(response).await?;
        let text = payload
            .get("response")
            .and_then(Value::as_str)
            .ok_or_else(|| LlmError::BadResponse("no response field".to_string()))?;
        let parsed: Value = serde_json::from_str(text)
            .map_err(|e| LlmError::BadResponse(format!("model output was not JSON: {e}")))?;
        parsed
            .get("rewrite")
            .and_then(Value::as_str)
            .map(|s| s.to_string())
            .ok_or_else(|| LlmError::BadResponse("no rewrite field".to_string()))
    }

    /// Timeout the client was built with; surfaced for operator logs.
    pub fn timeout(&self) -> std::time::Duration {
        self.timeout
    }
}

/// Build the slot-filling prompt: voice, facts as hard constraints, and
/// the exact JSON shape expected back. Small models follow structure
/// better than instructions, so the shape leads.
fn build_prompt(request: &GenerationRequest) -> String {
    let mut prompt = String::new();
    prompt.push_str(&request.voice);
    prompt.push_str("\n\nFill every slot in the JSON object below. ");
    prompt.push_str("Answer with a single JSON object and nothing else.\n");
    if !request.facts.is_empty() {
        prompt.push_str("These world facts are fixed; never contradict them:\n");
        for fact in &request.facts {
            prompt.push_str(&format!("- {} = {}\n", fact.key, fact.value));
        }
    }
    prompt.push_str("Required JSON shape: {");
    let shape: Vec<String> = request
        .slots
        .iter()
        .map(|s| format!("\"{s}\": \"...\""))
        .collect();
    prompt.push_str(&shape.join(", "));
    prompt.push('}');
    prompt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_carries_voice_facts_and_shape() {
        let req = GenerationRequest {
            voice: "terse ops log".to_string(),
            slots: vec!["hostname".to_string(), "error".to_string()],
            facts: vec![mirage_core::Fact {
                key: "infra.db.primary_host".to_string(),
                value: "db01.internal".to_string(),
                introduced_at: 3,
                seeded: true,
            }],
        };
        let prompt = build_prompt(&req);
        assert!(prompt.contains("terse ops log"));
        assert!(prompt.contains("infra.db.primary_host = db01.internal"));
        assert!(prompt.contains("\"hostname\": \"...\""));
        assert!(prompt.contains("\"error\": \"...\""));
    }

    #[test]
    fn request_holds_slots_and_facts() {
        let req = GenerationRequest {
            voice: "terse ops log".to_string(),
            slots: vec!["hostname".to_string(), "error".to_string()],
            facts: vec![mirage_core::Fact {
                key: "infra.db.primary_host".to_string(),
                value: "db01.internal".to_string(),
                introduced_at: 3,
                seeded: true,
            }],
        };
        assert_eq!(req.slots.len(), 2);
        assert_eq!(req.facts[0].key, "infra.db.primary_host");
    }

    #[test]
    fn error_messages_are_plain_english() {
        let e = LlmError::Incomplete {
            missing: vec!["hostname".to_string()],
        };
        let text = e.to_string();
        assert!(text.contains("hostname"));
        assert!(!text.is_empty());
    }

    async fn assert_oversized_response_rejected(declared_length: Option<usize>, body: Vec<u8>) {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fake Ollama");
        let addr = listener.local_addr().expect("fake Ollama address");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept fake Ollama request");
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            let length = declared_length
                .map(|length| format!("Content-Length: {length}\r\n"))
                .unwrap_or_default();
            let head = format!("HTTP/1.1 200 OK\r\n{length}Connection: close\r\n\r\n");
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        });
        let client = OllamaClient::new(
            &format!("http://{addr}"),
            "qwen2.5:3b",
            std::time::Duration::from_secs(5),
        )
        .expect("valid loopback test client");
        let error = client
            .is_serving()
            .await
            .expect_err("oversized response must be rejected");
        match error {
            LlmError::BadResponse(message) => {
                assert!(
                    message.contains("exceeds 1 MiB"),
                    "unexpected error: {message}"
                )
            }
            other => panic!("unexpected error kind: {other}"),
        }
    }

    #[tokio::test]
    async fn llm_rejects_oversized_declared_response_before_reading_body() {
        assert_oversized_response_rejected(Some(1024 * 1024 + 1), Vec::new()).await;
    }

    #[tokio::test]
    async fn llm_rejects_oversized_streamed_response() {
        assert_oversized_response_rejected(None, vec![b' '; 1024 * 1024 + 1]).await;
    }

    /// Live check against a running Ollama. Ignored by default because
    /// the test host may not be serving; run explicitly with
    /// `cargo test -p mirage-llm -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn live_ollama_fill_slots() {
        let client = OllamaClient::new(
            "http://127.0.0.1:11434",
            "qwen2.5:3b",
            std::time::Duration::from_secs(60),
        )
        .expect("valid loopback live-test client");
        let req = GenerationRequest {
            voice: "terse ops log".to_string(),
            slots: vec!["hostname".to_string(), "status".to_string()],
            facts: vec![],
        };
        let result = client.fill_slots(&req).await;
        assert!(result.is_ok(), "live generation failed: {:?}", result.err());
        assert!(result.unwrap().filled.get("hostname").is_some());
    }
}
