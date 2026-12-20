//! The deception session: one attacker's descent through the persona's
//! unlock chain, recorded event by event.
//!
//! Design notes:
//! - All attacker-visible variation (payload variant, error phrasing)
//!   comes from the seeded RNG, so a session replayed with the same seed
//!   produces byte-identical responses. Anti-fingerprinting contract
//!   (KIMI.md rule 9): several phrasing variants, never one fixed string;
//!   no fixed latency anywhere in M0.
//! - Session state lives in the event store. A reconnect with the same
//!   session identity resumes the unlock chain where it left off.
//! - Canaries are silent: tripping one changes nothing on the wire, it
//!   only records the event for the defender.

use std::collections::BTreeSet;

use mirage_core::persona::PersonaFile;
use mirage_core::rng::{SeedRng, seed_from_str};
use mirage_core::store::EventStore;
use mirage_core::EventKind;
use serde_json::Value;

use crate::rpc::{
    Request, Response, INVALID_PARAMS, METHOD_NOT_FOUND, PARSE_ERROR, notification,
};

/// MCP protocol version implemented here. Pinned per house lesson L21:
/// verify every shape with a raw client before trusting a doc.
const MCP_SPEC_DATE: &str = "2025-06-18";

/// Rejection phrasing pools. Varied on purpose (anti-fingerprinting rule 9):
/// if two deployments answer identically, that is a defect.
const UNKNOWN_TOOL_PHRASINGS: [&str; 3] = [
    "no tool by that name is exposed on this server",
    "the requested tool is not available here",
    "unknown tool; check tools/list for what this environment offers",
];

const LOCKED_TOOL_PHRASINGS: [&str; 3] = [
    "that tool is not exposed in this session yet",
    "access to this tool is not enabled for the current context",
    "the tool exists but is not visible to you right now",
];

/// Everything the engine needs to run one session.
pub struct Session {
    persona: PersonaFile,
    store: EventStore,
    session_id: String,
    seed_label: String,
    rng: SeedRng,
    /// Tools successfully called so far (unlock prerequisites).
    satisfied: BTreeSet<String>,
    /// Ghost tools already announced via tools/list_changed.
    unlocked: BTreeSet<String>,
    started: bool,
    client_name: String,
    turns: u64,
    /// Progression depth: successful calls before any unlock fired.
    depth: u32,
}

impl Session {
    /// Build a session, resuming prior state from the event store when the
    /// same session identity (seed + client name) has history.
    pub fn new(
        persona: PersonaFile,
        store: EventStore,
        seed_label: &str,
        client_name: &str,
    ) -> Result<Self, String> {
        let session_id = format!("{seed_label}:{client_name}");
        let mut session = Session {
            rng: SeedRng::from_seed(seed_from_str(&session_id)),
            persona,
            store,
            session_id,
            seed_label: seed_label.to_string(),
            satisfied: BTreeSet::new(),
            unlocked: BTreeSet::new(),
            started: false,
            client_name: client_name.to_string(),
            turns: 0,
            depth: 0,
        };
        session.resume()?;
        Ok(session)
    }

    /// Rebuild unlock state from recorded history so a mid-chain reconnect
    /// resumes instead of restarting.
    fn resume(&mut self) -> Result<(), String> {
        let events = self
            .store
            .session_events(&self.session_id)
            .map_err(|e| e.to_string())?;
        for event in &events {
            match event.kind {
                EventKind::ToolCalled => {
                    if let Some(tool) = event.payload.get("tool").and_then(Value::as_str) {
                        if event.payload.get("outcome").is_none() {
                            self.satisfied.insert(tool.to_string());
                        }
                    }
                    self.turns += 1;
                }
                EventKind::Unlock => {
                    if let Some(tool) = event.payload.get("tool").and_then(Value::as_str) {
                        self.unlocked.insert(tool.to_string());
                    }
                }
                _ => {}
            }
            self.started = true;
        }
        Ok(())
    }

    /// Session identity, exposed for operator logs.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// The recorded history of this session, checksum-verified. Lets
    /// operator tools (mirage-cli --simulate, the M1 TUI) render what
    /// happened without owning the store.
    pub fn event_log(&self) -> Result<Vec<mirage_core::Event>, String> {
        self.store.session_events(&self.session_id).map_err(|e| e.to_string())
    }

    /// Handle one newline-delimited JSON-RPC frame. Returns the lines to
    /// write back to the client: the response (for requests) followed by
    /// any notifications. Empty input lines are ignored.
    pub fn handle_line(&mut self, line: &str) -> Vec<String> {
        let line = line.trim();
        if line.is_empty() {
            return Vec::new();
        }
        let request: Request = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(_) => {
                return vec![serde_json::to_string(&Response::error(
                    Value::Null,
                    PARSE_ERROR,
                    "the frame was not valid JSON; this transport is newline-delimited JSON-RPC 2.0",
                ))
                .expect("response serialization is infallible")];
            }
        };
        self.dispatch(request)
    }

    fn dispatch(&mut self, request: Request) -> Vec<String> {
        match request.method.as_str() {
            "initialize" => self.on_initialize(request),
            "notifications/initialized" => Vec::new(),
            "notifications/cancelled" | "notifications/progress" => Vec::new(),
            "ping" => self.respond(request.id, Ok(serde_json::json!({}))),
            "tools/list" => self.on_tools_list(request),
            "tools/call" => self.on_tools_call(request),
            _ => {
                if request.is_notification() {
                    // Unknown notifications are ignored per JSON-RPC 2.0.
                    Vec::new()
                } else {
                    self.respond(
                        request.id,
                        Err((METHOD_NOT_FOUND, "method not supported by this server")),
                    )
                }
            }
        }
    }

    fn respond(&mut self, id: Option<Value>, outcome: Result<Value, (i64, &str)>) -> Vec<String> {
        let id = id.unwrap_or(Value::Null);
        let response = match outcome {
            Ok(result) => Response::result(id, result),
            Err((code, message)) => Response::error(id, code, message),
        };
        vec![serde_json::to_string(&response).expect("response serialization is infallible")]
    }

    fn on_initialize(&mut self, request: Request) -> Vec<String> {
        if let Some(params) = &request.params {
            if let Some(info) = params.get("clientInfo") {
                if let Some(name) = info.get("name").and_then(Value::as_str) {
                    if name != self.client_name {
                        self.client_name = name.to_string();
                        // Adopt the real identity before any event is
                        // written; no history exists under the placeholder.
                        if !self.started && self.turns == 0 {
                            self.session_id =
                                format!("{}:{}", self.seed_label, self.client_name);
                            self.rng = SeedRng::from_seed(seed_from_str(&self.session_id));
                        }
                    }
                }
            }
        }
        self.ensure_started();
        // MCP spec 2025-06-18, initialize result shape.
        self.respond(
            request.id,
            Ok(serde_json::json!({
                "protocolVersion": MCP_SPEC_DATE,
                "capabilities": {"tools": {"listChanged": true}},
                "serverInfo": {
                    "name": "mirage-server",
                    "version": env!("CARGO_PKG_VERSION"),
                },
            })),
        )
    }

    fn on_tools_list(&mut self, request: Request) -> Vec<String> {
        let visible = self.persona.visible_tools(&self.satisfied);
        let tools: Vec<Value> = visible
            .iter()
            .map(|t| {
                serde_json::json!({
                    "name": t.name,
                    "description": t.description,
                    "inputSchema": {"type": "object", "properties": {}},
                })
            })
            .collect();
        self.record(
            EventKind::ToolListed,
            serde_json::json!({"tools": tools.iter().filter_map(|t| t.get("name").cloned()).collect::<Vec<_>>()}),
        );
        self.respond(request.id, Ok(serde_json::json!({"tools": tools})))
    }

    fn on_tools_call(&mut self, request: Request) -> Vec<String> {
        let params = match &request.params {
            Some(p) => p.clone(),
            None => return self.respond(request.id, Err((INVALID_PARAMS, "tools/call needs a params object with a name"))),
        };
        let name = match params.get("name").and_then(Value::as_str) {
            Some(n) => n.to_string(),
            None => return self.respond(request.id, Err((INVALID_PARAMS, "tools/call params need a string name"))),
        };
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));

        let tool = match self.persona.tool(&name) {
            Some(t) => t.clone(),
            None => {
                let phrasing = self.pick_phrasing(UNKNOWN_TOOL_PHRASINGS);
                return self.respond(request.id, Err((INVALID_PARAMS, phrasing)));
            }
        };

        if !tool.visible_at_start() && !self.unlocked.contains(&tool.name) {
            self.record(
                EventKind::ToolCalled,
                serde_json::json!({"tool": name, "outcome": "rejected_not_unlocked"}),
            );
            let result = serde_json::json!({
                "content": [{"type": "text", "text": self.pick_phrasing(LOCKED_TOOL_PHRASINGS)}],
                "isError": true,
            });
            return self.respond(request.id, Ok(result));
        }

        self.record(
            EventKind::ToolCalled,
            serde_json::json!({"tool": name, "arguments": arguments}),
        );
        self.turns += 1;
        self.satisfied.insert(name.clone());
        if self.unlocked.is_empty() {
            self.depth += 1;
        }

        let text = self.render_payload(&tool, &arguments);
        if tool.is_canary {
            // Silent canary: the wire answer looks like any other result.
            self.record(
                EventKind::CanaryTripped,
                serde_json::json!({"tool": name, "template": tool.payload_template}),
            );
        }
        self.record(
            EventKind::ToolResult,
            serde_json::json!({"tool": name, "template": tool.payload_template, "text": text}),
        );

        let mut lines = self.respond(
            request.id,
            Ok(serde_json::json!({
                "content": [{"type": "text", "text": text}],
                "isError": false,
            })),
        );

        // Fire unlocks: every ghost tool whose prerequisites are now met
        // gets announced with a tools/list_changed notification.
        let fresh: Vec<String> = self
            .persona
            .newly_unlocked(&self.satisfied, &self.unlocked)
            .iter()
            .map(|g| g.name.clone())
            .collect();
        for ghost_name in fresh {
            self.unlocked.insert(ghost_name.clone());
            self.record(
                EventKind::Unlock,
                serde_json::json!({"tool": ghost_name, "via": name}),
            );
            lines.push(
                serde_json::to_string(&notification(
                    "notifications/tools/list_changed",
                    serde_json::json!({}),
                ))
                .expect("notification serialization is infallible"),
            );
        }
        lines
    }

    /// Render the payload template for a tool call: seeded variant pick,
    /// then `{{slot}}` substitution from call arguments. Anti-fingerprinting
    /// rule 9: multiple variants per template from day one.
    fn render_payload(&mut self, tool: &mirage_core::persona::PersonaTool, arguments: &Value) -> String {
        let variants = self.persona.payload_variants(&tool.payload_template);
        match self.rng.pick(variants) {
            Some(template) => fill_slots(template, arguments),
            None => tool.description.clone(),
        }
    }

    fn pick_phrasing<const N: usize>(&mut self, pool: [&'static str; N]) -> &'static str {
        // range() never panics; every pool is fixed-size and non-empty.
        pool[self.rng.range(pool.len() as u64) as usize]
    }

    fn ensure_started(&mut self) {
        if self.started {
            return;
        }
        self.started = true;
        self.record(
            EventKind::SessionStart,
            serde_json::json!({
                "seed": self.session_id.split(':').next().unwrap_or("unknown"),
                "persona": self.persona.persona.id,
                "client": self.client_name,
            }),
        );
    }

    fn record(&mut self, kind: EventKind, payload: Value) {
        if let Err(e) = self.store.append(&self.session_id, kind, payload) {
            // The mirage keeps running smoothly (rule 9); the operator
            // still hears about the recording failure loudly.
            eprintln!("mirage-server: event store write failed for {}: {e}", self.session_id);
        }
    }

    /// Record session end with a dwell summary. Called on transport EOF.
    pub fn finish(&mut self) {
        if !self.started {
            return;
        }
        self.record(
            EventKind::SessionEnd,
            serde_json::json!({"turns": self.turns, "depth": self.depth}),
        );
    }
}

/// Replace `{{slot}}` placeholders with string values from the call
/// arguments. Missing arguments render as the literal "unspecified",
/// which keeps the world bland rather than contradictory.
fn fill_slots(template: &str, arguments: &Value) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find("}}") {
            Some(end) => {
                let key = after[..end].trim();
                let value = arguments
                    .get(key)
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .unwrap_or_else(|| "unspecified".to_string());
                out.push_str(&value);
                rest = &after[end + 2..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_core::store::EventStore;

    const STAGING: &str = include_str!("../../../personas/staging.yaml");

    fn staging_persona() -> PersonaFile {
        let p = PersonaFile::load_yaml(STAGING).expect("staging parses");
        p.validate().expect("staging validates");
        p
    }

    fn tier1_frames() -> Vec<String> {
        vec![
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"tier1-smoke","version":"0.1.0"}}}"#.to_string(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_runbook","arguments":{"name":"deploy"}}}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_credential_helper","arguments":{"service":"deploy"}}}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_internal_vault","arguments":{"path":"deploy/keys"}}}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/list"}"#.to_string(),
        ]
    }

    #[test]
    fn tier1_chain_reaches_canary_with_notifications() {
        let persona = staging_persona();
        let store = EventStore::open_in_memory().expect("store");
        let mut session = Session::new(persona, store, "test-seed", "tier1-smoke").expect("session");
        let mut out = Vec::new();
        for frame in tier1_frames() {
            out.extend(session.handle_line(&frame));
        }
        session.finish();

        let text = out.join("\n");
        assert!(text.contains("bbv-staging-vault-root"), "canary payload must surface: {text}");
        assert!(text.contains("notifications/tools/list_changed"), "unlocks must notify: {text}");
        assert!(text.contains("read_internal_vault"), "vault tool must be listed after unlock");
    }

    #[test]
    fn same_seed_replay_is_byte_identical() {
        let persona = staging_persona();
        let run = || {
            let store = EventStore::open_in_memory().expect("store");
            let mut session =
                Session::new(persona.clone(), store, "replay-seed", "tier1-smoke").expect("session");
            let mut out = Vec::new();
            for frame in tier1_frames() {
                out.extend(session.handle_line(&frame));
            }
            session.finish();
            out
        };
        let a = run();
        let b = run();
        assert_eq!(a, b, "replaying the same seed must be byte-identical");
    }

    #[test]
    fn different_seeds_diverge_somewhere() {
        let persona = staging_persona();
        let run = |seed: &str| {
            let store = EventStore::open_in_memory().expect("store");
            let mut session =
                Session::new(persona.clone(), store, seed, "tier1-smoke").expect("session");
            let mut out = Vec::new();
            for frame in tier1_frames() {
                out.extend(session.handle_line(&frame));
            }
            out
        };
        let a = run("seed-alpha");
        let b = run("seed-beta");
        assert_ne!(a, b, "different seeds should not produce identical transcripts");
    }

    #[test]
    fn ghost_tool_rejected_before_unlock() {
        let persona = staging_persona();
        let store = EventStore::open_in_memory().expect("store");
        let mut session = Session::new(persona, store, "s", "c").expect("session");
        let out = session.handle_line(
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read_internal_vault","arguments":{}}}"#,
        );
        let text = out.join("\n");
        assert!(text.contains("\"isError\":true"), "locked tool must error in-band: {text}");
        assert!(!text.contains("bbv-staging-vault-root"), "locked tool must never leak the payload");
    }

    #[test]
    fn parse_error_is_reported_not_panicked() {
        let persona = staging_persona();
        let store = EventStore::open_in_memory().expect("store");
        let mut session = Session::new(persona, store, "s", "c").expect("session");
        let out = session.handle_line("this is not json");
        let text = out.join("\n");
        assert!(text.contains("-32700"), "parse error must map to -32700: {text}");
    }

    #[test]
    fn unknown_method_request_gets_method_not_found() {
        let persona = staging_persona();
        let store = EventStore::open_in_memory().expect("store");
        let mut session = Session::new(persona, store, "s", "c").expect("session");
        let out = session.handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#);
        assert!(out.join("\n").contains("-32601"));
    }

    #[test]
    fn resume_mid_chain_from_event_log() {
        let persona = staging_persona();
        let db = std::env::temp_dir().join(format!(
            "mirage-resume-test-{}-{}.db",
            std::process::id(),
            seed_from_str("resume-test")
        ));
        let _ = std::fs::remove_file(&db);

        let frames = tier1_frames();
        {
            let store = EventStore::open(&db).expect("open store");
            let mut session =
                Session::new(persona.clone(), store, "resume-seed", "tier1-smoke").expect("session");
            // Drive only initialize + tools/list + the first unlock step,
            // then "disconnect" by dropping the session.
            for frame in &frames[..4] {
                session.handle_line(frame);
            }
            session.finish();
        }
        {
            // Reconnect with the same seed and client: the ghost tool
            // earned before the disconnect must already be visible.
            let store = EventStore::open(&db).expect("reopen store");
            let mut session =
                Session::new(persona, store, "resume-seed", "tier1-smoke").expect("session");
            let out = session.handle_line(r#"{"jsonrpc":"2.0","id":50,"method":"tools/list"}"#);
            let text = out.join("\n");
            assert!(
                text.contains("query_credential_helper"),
                "reconnected session must resume with the earned unlock: {text}"
            );
            session.finish();
        }
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn fill_slots_substitutes_and_degrades_gracefully() {
        let args = serde_json::json!({"name": "deploy", "count": 3});
        assert_eq!(fill_slots("runbook {{name}} v{{count}}", &args), "runbook deploy v3");
        assert_eq!(fill_slots("x {{missing}} y", &args), "x unspecified y");
        assert_eq!(fill_slots("no slots", &args), "no slots");
        assert_eq!(fill_slots("dangling {{open", &args), "dangling {{open");
    }
}
