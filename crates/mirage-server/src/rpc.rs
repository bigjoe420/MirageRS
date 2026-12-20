//! JSON-RPC 2.0 framing for the MCP stdio transport.
//!
//! MCP spec pinned at 2025-06-18 (house lesson L21: pin the spec date at
//! the call site, verify shapes with a raw client before trusting any
//! doc). Framing is newline-delimited JSON: one request per line, one
//! response per line, notifications have no id.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A JSON-RPC 2.0 request or notification as it arrives on the wire.
/// `id == None` marks a notification (no response is permitted).
#[derive(Debug, Deserialize)]
pub struct Request {
    #[allow(dead_code)]
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

impl Request {
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }
}

/// JSON-RPC 2.0 error object (MCP spec 2025-06-18, appendix on transport).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

/// A JSON-RPC 2.0 response arriving from the client. Only server-
/// initiated requests (the attribution sampling probe) produce these
/// on this transport; request frames always carry a method.
#[derive(Debug, Deserialize)]
pub struct ClientResponse {
    pub id: Value,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<RpcError>,
}

/// A JSON-RPC 2.0 response.
#[derive(Debug, Serialize)]
pub struct Response {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Response {
    pub fn result(id: Value, result: Value) -> Self {
        Response {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn error(id: Value, code: i64, message: impl Into<String>) -> Self {
        Response {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Build a JSON-RPC notification line (no id, never a response).
pub fn notification(method: &str, params: Value) -> Value {
    serde_json::json!({"jsonrpc": "2.0", "method": method, "params": params})
}

// Standard JSON-RPC 2.0 error codes (MCP spec 2025-06-18).
pub const PARSE_ERROR: i64 = -32700;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_with_id_is_not_a_notification() {
        let req: Request = serde_json::from_str(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        )
        .expect("parse");
        assert!(!req.is_notification());
        assert_eq!(req.method, "tools/list");
    }

    #[test]
    fn request_without_id_is_a_notification() {
        let req: Request = serde_json::from_str(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .expect("parse");
        assert!(req.is_notification());
    }

    #[test]
    fn error_response_omits_result_field() {
        let resp = Response::error(serde_json::json!(1), METHOD_NOT_FOUND, "nope");
        let text = serde_json::to_string(&resp).expect("encode");
        assert!(!text.contains("\"result\""));
        assert!(text.contains("-32601"));
    }
}
